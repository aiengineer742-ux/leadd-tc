"""Counter-battery / bombardment engagement.

Ingests gunfire / artillery / rocket sensor lines, solves the firing point of
origin (triangulation by bearing-intersection from multiple acoustic/radar
sensors, or back-projection from a single bearing+range), predicts impact, and
automatically fires the counter-battery cue to the artillery/rocket counter
targeting system (e.g. a counter-artillery radar + fire-direction node on the
effector bus).

Sensor line formats on the RF/DF bridge and AMQP bus:
    ARTY,<lat>,<lon>,<caliber>,<bearing_deg>[,<range_km>]
        one observed round: lat/lon is the impact/near-impact mark, bearing is
        the azimuth to muzzle OR (when range present) the accepted grid line.
    SFX,<sensor>,<lat>,<lon>,<bearing_deg>,<toa_ms>
        acoustic/radar detection: bearing to muzzle from a sensor at (lat,lon).
    CBR,<lat>,<lon>,<range_km>,<type>
        solved counter-battery radar track: direct origin fix.

With >=2 intersecting bearings the module outputs a confidence-weighted fix.
"""
from __future__ import annotations

import math
import time
from typing import Dict, List, Optional, Tuple

from .config import GeofenceZone
from .models import Bombardment, Incident, haversine_km, bearing_deg
from .state import STATE


class CounterBattery:
    def __init__(self, zones: List[GeofenceZone]) -> None:
        self.zones = zones
        self.events: Dict[str, Bombardment] = {}
        self._bearings: Dict[str, List[Tuple[float, float, float, float]]] = {}
        # event_key -> [(sensor_lat, sensor_lon, bearing_deg, weight), ...]

    def ingest_arty(self, lat: float, lon: float, caliber: str,
                    bearing_deg: Optional[float], range_km: Optional[float],
                    sensor_lat: Optional[float] = None, sensor_lon: Optional[float] = None) -> Optional[Bombardment]:
        key = self._cluster_key(lat, lon)
        ev = self.events.get(key)
        if ev is None:
            ev = Bombardment(caliber=caliber or "UNKNOWN")
            self.events[key] = ev
            STATE.add_incident(Incident(
                level="CRITICAL",
                title="BOMBARDMENT — rounds inbound",
                detail=f"caliber={caliber or 'UNKNOWN'} impact mark {lat:.4f},{lon:.4f}",
            ))
        ev.rounds += 1
        ev.last_report = time.time()
        ev.impact_marked_lat, ev.impact_marked_lon = lat, lon

        observed: Optional[Tuple[float, float]] = None
        if range_km is not None and sensor_lat is not None:
            # back-project a single sighting from the sensor
            brg = math.radians(bearing_deg or 0.0)
            observed = (
                sensor_lat + (range_km / 111.32) * math.cos(brg),
                sensor_lon + (range_km / (111.32 * max(0.5, math.cos(math.radians(sensor_lat))))) * math.sin(brg),
            )
        if bearing_deg is not None:
            self._bearings.setdefault(key, []).append(
                (sensor_lat if sensor_lat is not None else lat,
                 sensor_lon if sensor_lon is not None else lon,
                 bearing_deg, 1.0)
            )
        if observed is not None:
            ev.origin_lat, ev.origin_lon = observed
            ev.origin_confidence = 0.6

        fix = self._solve(key)
        if fix is not None:
            ev.origin_lat, ev.origin_lon, ev.origin_confidence = fix
        ev.solution_age_s = 0.0
        return ev

    def ingest_cbr(self, lat: float, lon: float, range_km: float, typ: str) -> Optional[Bombardment]:
        """Direct origin fix from a counter-battery radar / UAV spotters."""
        key = f"CBR-{typ}"
        ev = self.events.get(key)
        if ev is None:
            ev = Bombardment(caliber=typ or "UNKNOWN")
            self.events[key] = ev
            STATE.add_incident(Incident(
                level="CRITICAL", title="CBR FIX — firing position solved",
                detail=f"counter-battery fix {lat:.4f},{lon:.4f} (range {range_km:.1f} km)",
            ))
        ev.rounds += 1
        ev.last_report = time.time()
        ev.origin_lat, ev.origin_lon, ev.origin_confidence = lat, lon, 0.9
        ev.solution_age_s = 0.0
        return ev

    def _cluster_key(self, lat: float, lon: float) -> str:
        # nearest zone, else raw cell; keeps south-Lebanon/Beqaa events separate
        for z in self.zones:
            if haversine_km(lat, lon, z.lat, z.lon) <= z.radius_km:
                return f"ARTY-{z.name}"
        return f"ARTY-{round(lat,1)}-{round(lon,1)}"

    def _solve(self, key: str) -> Optional[Tuple[float, float, float]]:
        """Least-squares-ish intersection of weighted bearing lines."""
        lines = self._bearings.get(key, [])
        if len(lines) < 2:
            return None
        cands_lat, cands_lon, weights = [], [], []
        for i in range(len(lines)):
            for j in range(i + 1, len(lines)):
                p = self._intersect(*lines[i][:2], lines[i][2], *lines[j][:2], lines[j][2])
                if p is not None:
                    cands_lat.append(p[0]); cands_lon.append(p[1])
                    weights.append((lines[i][3] + lines[j][3]) / 2.0)
        if not cands_lat:
            return None
        total = sum(weights) or 1.0
        mlat = sum(a * b for a, b in zip(cands_lat, weights)) / total
        mlon = sum(a * b for a, b in zip(cands_lon, weights)) / total
        # confidence from spread of the candidate cluster
        spread = sum(abs(a - mlat) + abs(b - mlon) for a, b in zip(cands_lat, cands_lon)) / max(1, len(cands_lat))
        conf = max(0.45, 0.95 - spread * 30.0)
        return mlat, mlon, conf

    @staticmethod
    def _intersect(lat1, lon1, brg1, lat2, lon2, brg2) -> Optional[Tuple[float, float]]:
        """Bearing-line intersection by triangle solve (local spherical scale)."""
        if abs((brg1 - brg2 + 180) % 360 - 180) < 3.0:
            return None  # near-parallel
        d = haversine_km(lat1, lon1, lat2, lon2)
        if d < 0.05:
            return None

        b01 = bearing_deg(lat1, lon1, lat2, lon2)   # baseline p1 -> p2
        b02 = bearing_deg(lat2, lon2, lat1, lon1)   # baseline p2 -> p1

        def interior(base_bearing: float, target_bearing: float) -> Optional[float]:
            ang = (target_bearing - base_bearing) % 360.0
            if ang > 180.0:
                ang = 360.0 - ang
            if ang < 0.5 or ang > 179.0:
                return None
            return math.radians(ang)

        A = interior(b01, brg1)               # angle at p1
        B = interior(b02, brg2)               # angle at p2
        if A is None or B is None or (A + B) >= math.pi:
            return None
        C = math.pi - A - B
        # distance p1 -> target via law of sines
        a = d * math.sin(B) / math.sin(C)
        b1 = math.radians(brg1)
        alat = lat1 + (a / 111.32) * math.cos(b1)
        alon = lon1 + (a / (111.32 * max(0.5, math.cos(math.radians(lat1))))) * math.sin(b1)
        return alat, alon

    def time_step(self) -> List[Bombardment]:
        """Age solutions, clear stale events, return active list."""
        now = time.time()
        out = []
        for key in list(self.events.keys()):
            ev = self.events[key]
            ev.solution_age_s = now - ev.first_report
            if now - ev.last_report > 90:
                ev.status = "CLEARED"
            elif ev.cbr_order is not None:
                ev.status = "CSPND"
            else:
                ev.status = "FIRING"
            out.append(ev)
        return out


def _bearing(lat1, lon1, lat2, lon2):  # helper re-export
    return bearing_deg(lat1, lon1, lat2, lon2)