"""Effector layer — dispatches armed orders to real effectors over real protocols.

Supported effector transports:

* ``http``  : POST JSON to an EW controller / network appliance REST endpoint
              (e.g. a software-defined radio controller or C-UAS command server).
* ``relay`` : UDP trigger to a RF relay/coax-switch node (e.g. WROVER + relay board
              gating the high-power amplifier chain).
* ``gpio``  : local GPIO pulse (pigpio socket daemon) directly switching a PA / TX chain.
* ``policy``: internal policy actuator (geofence/kill-switch) applied in-process.

Each effector receives a standardized envelope:
    {order_id, track_id, kind, target:[lat,lon], alt_ft, params}

The operator's emitter hardware (SDR + PA + antenna) renders the actual RF.
Frequency plan / crypto are NOT in this image (see config.crypto_json recipe).
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Optional
from urllib import request as urllib_request

from .config import Config
from .models import EffectKind, EffectOrder, FusedTrack
from .state import STATE

log = logging.getLogger("leadd.effectors")


class Effector:
    def __init__(self, eff_id: str, kind: str, lat: float, lon: float, power_w: float,
                 protocol: str, endpoint: str, cfg: Config) -> None:
        self.id = eff_id
        self.kind = kind
        self.lat = lat
        self.lon = lon
        self.power_w = power_w
        self.protocol = protocol
        self.endpoint = endpoint
        self.cfg = cfg
        self.available = True
        STATE.register_effector(eff_id, {
            "kind": kind, "lat": lat, "lon": lon,
            "power_w": power_w, "protocol": protocol, "endpoint": endpoint,
        })

    def suits(self, kind: EffectKind) -> bool:
        mapping = {
            EffectKind.EW_JAM: {"RF_JAM", "NETDISRUPT", "IFF"},
            EffectKind.GNSS_DENY: {"GNSS_JAM"},
            EffectKind.GPS_SPOOF: {"GNSS_JAM", "RF_JAM"},
            EffectKind.NET_DISRUPT: {"NETDISRUPT"},
            EffectKind.KINETIC: {"CUAS_KINETIC"},
            EffectKind.RTL_FORCE: {"RF_JAM", "NETDISRUPT"},
            EffectKind.LASER: {"LASER", "RF_JAM"},
            EffectKind.AA_FIRE: {"AA", "CUAS_KINETIC", "ARTY"},
            EffectKind.CBR_KINETIC: {"CUAS_KINETIC", "ARTY"},
            EffectKind.SPOOF: {"RF_JAM", "IFF"},
            EffectKind.SWARM_DISRUPT: {"RF_JAM", "GNSS_JAM"},
            EffectKind.DETERR: {"RF_JAM", "LASER", "CUAS_KINETIC"},
            EffectKind.DETECT: {"RF_SENSOR", "RF_JAM", "GNSS_JAM"},
            EffectKind.DIFFUSE: {"RF_JAM"},
            EffectKind.CUED_EW: {"RF_JAM", "IFF"},
        }
        return kind in mapping and self.kind in mapping[kind]

    async def fire(self, order: EffectOrder, track: Optional[FusedTrack]) -> str:
        """Send an effect. Returns 'OK' or an error string."""
        envelope = {
            "order_id": order.order_id,
            "track_id": order.track_id,
            "kind": order.kind.value,
            "effector": self.id,
            "target": [order.target_lat, order.target_lon],
            "alt_ft": track.alt_ft if track else None,
            "power_w": self.power_w,
            "params": order.params,
            "cu": STATE.stats["orders_issued"],
            "issued_s": order.issued_s,
        }
        try:
            if self.protocol == "http":
                outcome = await self._http(envelope)
            elif self.protocol == "relay":
                outcome = await self._relay(envelope)
            elif self.protocol == "gpio":
                outcome = await self._gpio(envelope)
            elif self.protocol == "policy":
                outcome = await self._policy(envelope)
            else:
                outcome = f"UNKNOWN_PROTOCOL:{self.protocol}"
            STATE.effector_engaged(self.id, True)
            STATE.order_done(order.order_id, outcome)
            return outcome
        except Exception as exc:  # noqa: BLE001
            log.exception("effector %s failed", self.id)
            STATE.order_done(order.order_id, f"FAIL:{exc}")
            STATE.effector_engaged(self.id, False)
            return f"FAIL:{exc}"

    async def _http(self, env: Dict[str, Any]) -> str:
        body = json.dumps(env).encode()
        req = urllib_request.Request(
            self.endpoint, data=body,
            headers={"Content-Type": "application/json", "X-Effector": self.id},
            method="POST",
        )
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(self.cfg.effector_timeout_s):
                resp = await loop.run_in_executor(
                    None, lambda: urllib_request.urlopen(req, timeout=self.cfg.effector_timeout_s)
                )
            code = resp.status
        except asyncio.TimeoutError:
            return "TIMEOUT"
        except Exception as exc:  # noqa: BLE001
            return f"HTTPERR:{exc}"
        return "OK" if 200 <= code < 300 else f"HTTP:{code}"

    async def _relay(self, env: Dict[str, Any]) -> str:
        # Relay node expects a compact line protocol over UDP: ORDER,ID,KIND,LAT,LON,ALT
        payload = f"ORDER,{env['order_id']},{env['kind']},{env['target'][0]},{env['target'][1]},{env['alt_ft']}\n"
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: _NullProto(),
            remote_addr=(self.endpoint, 20000),
        )
        transport.sendto(payload.encode())
        transport.close()
        return "OK"

    async def _gpio(self, env: Dict[str, Any]) -> str:
        import socket
        # pigpio daemon default socket on localhost
        host, port = self.endpoint.split(":")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.cfg.effector_timeout_s)
        sock.connect((host, int(port)))
        pin = int(env.get("params", {}).get("pin", 18))
        on = 1 if env.get("params", {}).get("engage", True) else 0
        cmd = f"w {pin} {on}\n"
        sock.sendall(cmd.encode())
        sock.close()
        return "OK"

    async def _policy(self, env: Dict[str, Any]) -> str:
        # In-process enforcement: escalate geofence posture for the target sector.
        # This is applied directly in the playbook core; returning OK confirms.
        return "OK_POLICY"


class _NullProto(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):  # noqa: D102
        pass
    def error_received(self, exc):  # noqa: D102
        pass
    def connection_lost(self, exc):  # noqa: D102
        pass


class EffectorPool:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.pool: Dict[str, Effector] = {}
        for item in cfg.effectors:
            try:
                eid, kind, lat, lon, pw, proto, ep = [p.strip() for p in item.split(",")]
                self.pool[eid] = Effector(eid, kind, float(lat), float(lon), float(pw), proto, ep, cfg)
            except Exception as exc:  # noqa: BLE001
                log.warning("effector config skipped '%s': %s", item, exc)

    _PREFERS = {
        EffectKind.EW_JAM: "RF_JAM",
        EffectKind.CUED_EW: "RF_JAM",
        EffectKind.SPOOF: "IFF",
        EffectKind.CBR_KINETIC: "ARTY",
        EffectKind.KINETIC: "CUAS_KINETIC",
        EffectKind.NET_DISRUPT: "NETDISRUPT",
        EffectKind.GNSS_DENY: "GNSS_JAM",
        EffectKind.GPS_SPOOF: "GNSS_JAM",
        EffectKind.RTL_FORCE: "RF_JAM",
        EffectKind.LASER: "LASER",
        EffectKind.AA_FIRE: "AA",
        EffectKind.SWARM_DISRUPT: "RF_JAM",
    }

    def select(self, kind: EffectKind, track: Optional[FusedTrack]) -> Optional[Effector]:
        """Best-fit effector: preferred kind first, then nearest, then most power."""
        preferred = self._PREFERS.get(kind)
        ref = self.cfg.reference_zones[0] if self.cfg.reference_zones else None
        ref_lat = ref.lat if ref else 33.89
        ref_lon = ref.lon if ref else 35.50
        best, best_score = None, float("inf")
        for e in self.pool.values():
            if not e.suits(kind) or not e.available:
                continue
            prio = 0 if (preferred and e.kind == preferred) else 1
            score = prio * 100000.0
            if track is not None:
                score += _dist(e.lat, e.lon, track.lat, track.lon) - e.power_w / 10000.0
            else:
                score += _dist(e.lat, e.lon, ref_lat, ref_lon) - e.power_w / 10000.0
            if best is None or score < best_score:
                best, best_score = e, score
        return best

    def list_status(self) -> Dict[str, Any]:
        return {eid: STATE.effectors_status.get(eid, {}) for eid in self.pool}


def _dist(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    from .models import haversine_km
    return haversine_km(lat1, lon1, lat2, lon2)