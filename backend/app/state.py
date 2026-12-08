"""Process-wide runtime state and websocket broadcast hub."""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set

from .models import FusedTrack, Incident, EffectOrder


class Hub:
    """Fan-out bus for pushing live updates to any number of websocket clients."""

    def __init__(self) -> None:
        self._clients: Set[asyncio.Queue] = set()
        self._lock = asyncio.Lock()

    async def connect(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        async with self._lock:
            self._clients.add(q)
        return q

    async def disconnect(self, q: asyncio.Queue) -> None:
        async with self._lock:
            self._clients.discard(q)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        payload = json.dumps(message, default=str)
        async with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(payload)
                except Exception:  # noqa: BLE001
                    pass


class RuntimeState:
    def __init__(self) -> None:
        self.hub = Hub()
        self.tracks: Dict[str, FusedTrack] = {}
        self.lock = threading.Lock()
        self.effectors_status: Dict[str, Dict[str, Any]] = {}
        self.incidents: Deque[Incident] = deque(maxlen=2000)
        self.orders: Deque[EffectOrder] = deque(maxlen=2000)
        self.stats: Dict[str, Any] = {
            "started": time.time(),
            "sensor_reports": 0,
            "fused_updates": 0,
            "orders_issued": 0,
            "orders_failed": 0,
            "incidents": 0,
            "threats_active": 0,
        }
        self.autonomous: bool = True
        self.mode: str = "OPERATIONAL"
        self.vault_status: Dict[str, Any] = {"loaded": False, "source": ""}
        self.zones: List[Dict[str, Any]] = []
        self.range_status: Dict[str, Any] = {
            "enabled": False, "target": "", "ports": [],
            "link_health_pct": 100.0, "attack_active": False,
            "packets_sent": 0, "verdict": "IDLE",
        }
        self.airspace: Dict[str, Any] = {
            "airstrikes": [], "drones": {"total": 0, "by_region": {}, "swarms": []},
            "artillery": {"zones_under_fire": 0, "events": [], "cbr_orders": 0,
                          "shells": 0, "spm": 0},
        }
        self.range_hold: bool = False      # keep 24/7 network attack engaged

    # --- thread-safe mutation helpers ---
    def snapshot(self) -> List[FusedTrack]:
        with self.lock:
            return [t for t in self.tracks.values()]

    def put_track(self, t: FusedTrack) -> None:
        with self.lock:
            self.tracks[t.track_id] = t

    def remove_track(self, track_id: str) -> None:
        with self.lock:
            self.tracks.pop(track_id, None)

    def add_incident(self, inc: Incident) -> None:
        with self.lock:
            self.incidents.appendleft(inc)
            self.stats["incidents"] += 1

    def set_bombardments(self, items: List[Dict[str, Any]]) -> None:
        self.bombardments = items

    bombardments: List[Dict[str, Any]] = []

    def add_order(self, o: EffectOrder) -> None:
        with self.lock:
            self.orders.appendleft(o)
            self.stats["orders_issued"] += 1

    def order_done(self, order_id: str, outcome: str) -> None:
        with self.lock:
            for o in self.orders:
                if o.order_id == order_id:
                    o.outcome = outcome
                    if outcome != "OK":
                        self.stats["orders_failed"] += 1
                    break

    def threat_count(self) -> int:
        with self.lock:
            return sum(1 for t in self.tracks.values() if t.threat.value in ("ALERT", "CRITICAL"))

    def engaged_track_count(self) -> int:
        """Fast hostile-in-fence count for the high-frequency protector."""
        with self.lock:
            return sum(1 for t in self.tracks.values()
                       if t.threat.value in ("ALERT", "CRITICAL") and t.in_zone)

    def has_hostile_in_fence(self) -> bool:
        with self.lock:
            for t in self.tracks.values():
                if t.threat.value in ("ALERT", "CRITICAL") and t.in_zone:
                    return True
            return False

    def public_state(self) -> Dict[str, Any]:
        tracks = [t.as_dict() for t in self.snapshot()]
        incidents = [i.as_dict() for i in self._incidents_list()]
        orders = [o.as_dict() for o in self._orders_list()]
        eff = {k: v for k, v in self.effectors_status.items()}
        eff_positions = [{
            "id": k,
            "lat": v.get("lat"),
            "lon": v.get("lon"),
            "kind": v.get("kind"),
            "power_w": v.get("power_w"),
            "endpoint": v.get("endpoint"),
            "engaged_on": v.get("engaged", False),
        } for k, v in eff.items()]
        self.stats["threats_active"] = self.threat_count()
        out = {
            "theater": self.name,
            "mode": self.mode,
            "autonomous": self.autonomous,
            "vault": self.vault_status,
            "stats": self.stats,
            "zones": self.zones,
            "tracks": tracks,
            "bombardments": self.bombardments,
            "airspace": self.airspace,
            "range": self.range_status,
            "incidents": incidents[:100],
            "orders": orders[:100],
            "effectors": eff,
            "effector_positions": eff_positions,
        }
        return out

    def _incidents_list(self) -> List[Incident]:
        with self.lock:
            return list(self.incidents)

    def _orders_list(self) -> List[EffectOrder]:
        with self.lock:
            return list(self.orders)

    def register_effector(self, eff_id: str, info: Dict[str, Any]) -> None:
        self.effectors_status[eff_id] = {
            "reg": time.time(),
            "last_cmd": 0,
            "last_outcome": "AWAITING",
            "engaged": False,
            **info,
        }

    def effector_engaged(self, eff_id: str, on: bool) -> None:
        if eff_id in self.effectors_status:
            self.effectors_status[eff_id]["engaged"] = on
            self.effectors_status[eff_id]["last_cmd"] = time.time()


STATE = RuntimeState()
STATE.name = "LEBANON-AIR-C2"