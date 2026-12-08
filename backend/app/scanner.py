"""Advanced Airspace Threat Scanner.

Sweeps every fused track and bombardment event each cycle and classifies the
three threat families the operator must break / prevent / force out:

* ARTILLERY — shells inbound into a protected zone: linked to counter-battery
  events, shells-per-minute, and its own counter-cue (CBR_KINETIC).
* AIRSTRIKE — fast, masked (or military) inbound flight closing on a protected
  zone: an air-raid plot with time-to-impact that keeps the network / EW attack
  latched on the attacker's C2.
* DRONE — UAS counts per zone, swarm detection (>=3 in one zone), per-region
  breakdown for South Lebanon / Beqaa / full Lebanon.

The scanner publishes a `airspace` summary to the dashboard and raises
``STATE.range_hold`` whenever any family is active, which keeps the 24/7
network-attack protector engaged the entire time the threat exists.
"""
from __future__ import annotations

import logging
import time
from typing import Dict, List, Optional

from .arty import CounterBattery
from .config import GeofenceZone
from .models import FusedTrack, Incident, ThreatLevel, TrackClass, haversine_km
from .state import STATE

log = logging.getLogger("leadd.scanner")

_CLASS_SPEED_KT = 250.0          # airstrike: strike-jet closing speed (not transport)
_MASKED = {"7500", "7600", "7700", "0000"}

REGIONS = {
    "SOUTH_LB": ["TYRE-S", "NABATIEH-S", "SIDON-S", "MARJEYOUN-S"],
    "BEQAA": ["BEKAA-VALLEY", "QAA-BORDER", "HERMEL-BORDER", "BAALBEK-WATCH"],
    "CENTRAL": ["BEIRUT-OPS", "TRIPOLI-OPS"],
}


class AirStrikePlot:
    def __init__(self, track_id: str, zone: str, lat: float, lon: float,
                 speed_kt: float, heading_deg: float) -> None:
        self.track_id = track_id
        self.zone = zone
        self.lat = lat
        self.lon = lon
        self.speed_kt = speed_kt
        self.heading_deg = heading_deg
        self.first_seen = time.time()
        self.last_seen = time.time()

    def as_dict(self) -> Dict[str, object]:
        return {
            "track_id": self.track_id, "zone": self.zone,
            "lat": round(self.lat, 5), "lon": round(self.lon, 5),
            "heading_deg": round(self.heading_deg, 0),
            "speed_kt": round(self.speed_kt, 0),
            "age": round(time.time() - self.last_seen, 1),
        }


class ThreatScanner:
    def __init__(self, cfg, zones: List[GeofenceZone],
                 counter_battery: Optional[CounterBattery] = None) -> None:  # noqa: ANN001
        self.cfg = cfg
        self.zones = zones
        self.cbr = counter_battery
        self.plots: Dict[str, AirStrikePlot] = {}
        self._track_zone: Dict[str, str] = {}
        self._swarm_seen: Dict[str, float] = {}

    # --- one pass over the current state -------------------------------------
    def scan(self) -> Dict[str, object]:
        tracks = STATE.snapshot()
        active_plots = self._scan_airstrikes(tracks)
        drone = self._scan_drones(tracks)
        arty = self._scan_artillery()
        summary = {"airstrikes": [p.as_dict() for p in active_plots.values()],
                   "drones": drone, "artillery": arty}
        STATE.airspace = summary
        # 24/7 hold: keep the network attack engaged whenever any family is live
        self.set_range_hold(bool(active_plots or drone["total"] or arty["zones_under_fire"]))
        return summary

    # --- artillery -----------------------------------------------------------
    def _scan_artillery(self) -> Dict[str, object]:
        if self.cbr is None:
            return {"zones_under_fire": 0, "events": [], "cbr_orders": 0}
        active = self.cbr.time_step()
        firing = [b for b in active if b.status == "FIRING"]
        # shells per minute across active events
        spm = 0
        for b in firing:
            age = max(1.0, b.solution_age_s if b.solution_age_s else time.time() - b.first_report)
            spm += int(b.rounds / (age / 60.0))
        return {
            "zones_under_fire": len(firing),
            "events": [b.as_dict() for b in firing],
            "cbr_orders": sum(1 for b in active if b.cbr_order),
            "shells": sum(b.rounds for b in firing),
            "spm": spm,
        }

    # --- airstrikes ----------------------------------------------------------
    def _scan_airstrikes(self, tracks: List[FusedTrack]) -> Dict[str, AirStrikePlot]:
        now = time.time()
        active: Dict[str, AirStrikePlot] = {}
        for t in tracks:
            # airstrike plots are military-class fast inbound only (civil high-
            # threat traffic is handled by the normal playbook, not air-raid plots)
            if t.cls != TrackClass.MILITARY:
                continue
            spd_kt = (t.speed_mps or 0) * 1.94384
            masked = not t.squawk or t.squawk in _MASKED
            is_fast = spd_kt >= _CLASS_SPEED_KT
            if not (is_fast and (t.in_zone or masked)):
                continue
            plot = self.plots.get(t.track_id) or AirStrikePlot(
                t.track_id, t.in_zone or "APPROACH", t.lat, t.lon, spd_kt, t.heading_deg or 0)
            plot.lat, plot.lon = t.lat, t.lon
            plot.speed_kt = spd_kt
            plot.zone = t.in_zone or plot.zone
            plot.last_seen = now
            active[t.track_id] = plot
            if t.track_id not in self.plots:
                self._log_alarm(t, "AIRSTRIKE INBOUND", spd_kt)
        # stale plots fade
        for tid in [k for k, v in self.plots.items()
                    if now - v.last_seen > self.cfg.track_lost_s]:
            self.plots.pop(tid, None)
        self.plots.update(active)
        return active

    def _log_alarm(self, t: FusedTrack, title: str, spd_kt: float) -> None:
        STATE.add_incident(Incident(
            level="CRITICAL", title=title,
            detail=(f"track={t.track_id} src={t.source.value} {spd_kt:.0f}kt {t.heading_deg or 0:.0f}° "
                    f"target={t.in_zone or 'approach'} emitters={t.emitters}"),
            track_id=t.track_id, zone=t.in_zone or "",
        ))

    # --- drones --------------------------------------------------------------
    def _scan_drones(self, tracks: List[FusedTrack]) -> Dict[str, object]:
        uas = [t for t in tracks if t.cls == TrackClass.UAS]
        by_region = {}
        for region, names in REGIONS.items():
            by_region[region] = sum(1 for t in uas if t.in_zone in names)
        swarms = []
        for zone in set(t.in_zone for t in uas if t.in_zone):
            n = sum(1 for t in uas if t.in_zone == zone)
            if n >= 3:
                swarms.append({"zone": zone, "uas": n})
        return {"total": len(uas), "by_region": by_region, "swarms": swarms}

    def set_range_hold(self, on: bool) -> None:
        STATE.range_hold = on


def nearest_zone(zones: List[GeofenceZone], lat: float, lon: float) -> Optional[str]:
    best, bd = None, float("inf")
    for z in zones:
        d = haversine_km(lat, lon, z.lat, z.lon)
        if d < bd:
            bd, best = d, z.name
    return best