"""LeAAD-TC — Lebanese Autonomous Air-Defense Theater Control.

FastAPI application. Serves:
  * live REST + WebSocket state feed (no user interaction required)
  * static battle-map frontend
  * control endpoints for human override / disarm / manual cue

Startup wiring:
  real sensor bridges (ADS-B / RF/DF / AMQP) and threat controller run as
  background asyncio tasks. All effect orders reach real effectors.
"""
from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import Config, load_config
from .crypto import CryptoVault
from .cyber_range import RangeMonitor, create_range
from .effectors import EffectorPool
from .fusion import FusionEngine
from .models import EffectKind, EffectOrder, Incident, RawReport, ThreatLevel, TrackClass, TrackSource
from .notify import Notifier
from .playbooks import PlaybookEngine
from .protector import NetAttackProtector
from .selftest import SelfTestBackfeed
from .sensors import ADSBBridge, AMQPBridge, RFBridge
from .state import STATE
from .threats import ThreatController

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("leadd")

CFG = load_config()
VAULT = CryptoVault(CFG.crypto_json)
FUSION = FusionEngine(CFG)
POOL = EffectorPool(CFG)
NOTIFIER = Notifier(CFG)
PLAYBOOKS = PlaybookEngine(CFG, POOL, VAULT)
PLAYBOOKS.set_notifier(NOTIFIER)
CONTROLLER = ThreatController(CFG, FUSION, POOL, PLAYBOOKS)

STATE.name = CFG.theater_name
STATE.autonomous = CFG.autonomous
STATE.mode = "TRAINING_BACKFEED" if CFG.use_simulator else "OPERATIONAL"

# --- Cyber range (closed lab effectors) --------------------------------------
RANGE = None
RANGE_MONITOR = None
PROTECTOR = None
if CFG.range_enabled:
    victim, executor, monitor = create_range(
        victim_tcp=CFG.range_victim_tcp,
        victim_udp=CFG.range_victim_udp,
        victim_health=CFG.range_victim_health,
        executor_port=CFG.range_executor_port,
        ttl_s=CFG.range_ttl_s,
        range_target_host=CFG.range_target_host,
        range_target_ports=CFG.range_target_ports,
    )
    RANGE = executor
    RANGE_MONITOR = monitor
    PROTECTOR = NetAttackProtector(CFG, executor, monitor)
    STATE.range_status.update({
        "enabled": True,
        "target": f"{CFG.range_target_host}:{CFG.range_target_ports}",
        "ports": list(CFG.range_target_ports),
        "hz_target": CFG.protect_freq_hz,
        "hz": CFG.protect_freq_hz,
        "verdict": "PROTECTOR_ARMED",
    })
    log.warning("CYBER RANGE ACTIVE: attacks confined to %s (loopback/10/192.168 allowlist)",
                STATE.range_status["target"])
STATE.vault_status = VAULT.envelope_status()
STATE.zones = [{
    "name": z.name, "lat": z.lat, "lon": z.lon, "radius_km": z.radius_km,
    "ceiling_ft": z.ceiling_ft, "floor_ft": z.floor_ft, "denied": z.denied,
} for z in CFG.reference_zones]


class ManualCue(BaseModel):
    kind: str
    track_id: str = ""
    effector: str = ""
    target_lat: Optional[float] = None
    target_lon: Optional[float] = None
    params: Dict = {}


async def _range_monitor_loop() -> None:
    """Probes the range victim every sweep and reports the attack effect."""
    last_verdict = None
    while True:
        try:
            if RANGE_MONITOR is not None:
                res = await asyncio.get_running_loop().run_in_executor(None, RANGE_MONITOR.probe)
                ex = RANGE.status() if RANGE is not None else {}
                health = float(res.get("healthy_pct", 100.0))
                attack = bool(ex.get("active", False)) if ex else False
                verdict = "EFFECT_VERIFIED" if (attack and health < CFG.range_healthy_pct) else \
                          "ATTACKING" if attack else \
                          "LINK_HEALTHY" if health >= CFG.range_healthy_pct else "DEGRADED"
                STATE.range_status.update({
                    "link_health_pct": health,
                    "attack_active": attack,
                    "packets_sent": int(ex.get("packets_sent", 0)),
                    "sessions": int(ex.get("sessions", 0)),
                    "cues_recorded": int(ex.get("cues_recorded", 0)),
                    "verdict": verdict,
                })
                if verdict in ("EFFECT_VERIFIED", "LINK_HEALTHY") and verdict != last_verdict:
                    if verdict == "EFFECT_VERIFIED":
                        STATE.add_incident(Incident(
                            level="CRITICAL", title="NETWORK ATTACK EFFECT VERIFIED",
                            detail=(f"hostile C2 link disrupted: target {STATE.range_status['target']} "
                                    f"health {health:.0f}% < gate {CFG.range_healthy_pct:.0f}% | "
                                    f"{int(ex.get('packets_sent', 0))} pkts sent"),
                        ))
                    elif last_verdict in ("EFFECT_VERIFIED", "ATTACKING"):
                        STATE.add_incident(Incident(
                            level="INFO", title="TARGET LINK RECOVERED",
                            detail=f"hostile C2 link back up ({health:.0f}%) — threat cleared or attack released",
                        ))
                    last_verdict = verdict
            await STATE.hub.broadcast({"type": "state", "data": STATE.public_state()})
        except Exception as exc:  # noqa: BLE001
            log.exception("range monitor error: %s", exc)
        await asyncio.sleep(1.0)


async def _startup_tasks() -> List[asyncio.Task]:
    tasks = [
        asyncio.create_task(CONTROLLER.run(), name="controller"),
        asyncio.create_task(RFBridge(CFG, CONTROLLER).run(), name="rf-bridge"),
        asyncio.create_task(ADSBBridge(CFG, CONTROLLER).run(), name="adsb-bridge"),
        asyncio.create_task(AMQPBridge(CFG, CONTROLLER).run(), name="amqp-bridge"),
    ]
    if CFG.range_enabled:
        if PROTECTOR is not None and CFG.protect_enabled:
            # 24/7 continuous protector @ PROTECT_FREQ_HZ, zero clicks
            tasks.append(asyncio.create_task(PROTECTOR.run(), name="protector"))
        else:
            tasks.append(asyncio.create_task(_range_monitor_loop(), name="range-monitor"))
    if CFG.use_simulator:
        tasks.append(asyncio.create_task(SelfTestBackfeed(CFG, CONTROLLER).run(), name="selftest"))
    return tasks


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("=== LeAAD-TC online ===")
    log.info("autonomous=%s, vault=%s", CFG.autonomous, VAULT.envelope_status())
    tasks = await _startup_tasks()
    yield
    for t in tasks:
        t.cancel()


FRONTEND = Path(CFG.frontend_dir).resolve()

app = FastAPI(title="LeAAD-TC", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=FRONTEND), name="static")

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _auth(key: Optional[str] = Depends(_API_KEY_HEADER)) -> None:
    if key != CFG.api_key:
        raise HTTPException(status_code=401, detail="bad or missing X-API-Key")


@app.get("/")
async def index():
    return FileResponse(FRONTEND / "index.html")


@app.get("/api/state")
async def api_state():
    return JSONResponse(STATE.public_state())


@app.get("/api/state/raw")
async def api_state_raw(auth: None = Depends(_auth)):
    return JSONResponse(STATE.public_state())


@app.get("/api/vault")
async def api_vault(auth: None = Depends(_auth)):
    return JSONResponse(VAULT.envelope_status())


@app.get("/api/incidents")
async def api_incidents(limit: int = 50, auth: None = Depends(_auth)):
    return JSONResponse(STATE._incidents_list()[:limit])

@app.post("/api/cue")
async def api_cue(cue: ManualCue, auth: None = Depends(_auth)):
    """Human-initiated cue. Real effect, immediately issued."""
    try:
        kind = EffectKind(cue.kind)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"unknown kind {cue.kind}")
    target = POOL.select(kind, None)
    order = EffectOrder(
        track_id=cue.track_id or "MANUAL",
        kind=kind,
        effector=cue.effector or (target.id if target else "NONE"),
        target_lat=cue.target_lat,
        target_lon=cue.target_lon,
        params=cue.params,
    )
    STATE.add_order(order)
    if order.effector in POOL.pool:
        asyncio.get_event_loop().create_task(POOL.pool[order.effector].fire(order, None))
    return order.as_dict()


@app.post("/api/disarm")
async def api_disarm(auth: None = Depends(_auth)):
    """Immediate stand-down of all effectors (manual master override)."""
    for e in POOL.pool.values():
        STATE.effector_engaged(e.id, False)
    STATE.add_incident(Incident(level="INFO", title="MASTER DISARM", detail="all effectors stood down by operator"))
    return {"status": "DISARMED"}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    q = await STATE.hub.connect()
    try:
        # push a full snapshot immediately so the map pops with no click
        await ws.send_text(__import__("json").dumps({"type": "state", "data": STATE.public_state()}))
        while True:
            try:
                payload = await asyncio.wait_for(q.get(), timeout=30)
                await ws.send_text(payload)
            except asyncio.TimeoutError:
                await ws.send_text(__import__("json").dumps({"type": "ping"}))
    except WebSocketDisconnect:
        pass
    finally:
        await STATE.hub.disconnect(q)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=CFG.http_host, port=CFG.http_port, log_level="info")