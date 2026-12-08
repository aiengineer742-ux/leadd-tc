"""Multi-sensor fusion. Associates raw reports to tracks with nearest-neighbour
association and alpha-beta smoothing, then consolidates emitter/classification
evidence across sources."""
from __future__ import annotations

import time
from typing import Dict, List, Optional

from .config import Config
from .models import (
    FusedTrack,
    RawReport,
    TrackClass,
    TrackSource,
    haversine_km,
)
from .state import STATE

_ASSOC_MAX_KM = 6.0          # max distance to associate a report to an existing track
_ALPHA = 0.45                # position smoothing gain
_BETA = 0.18                 # velocity gain


class FusionEngine:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def ingest(self, report: RawReport) -> Optional[FusedTrack]:
        STATE.stats["sensor_reports"] += 1
        now = time.time()
        best_id, best_km = None, float("inf")

        with STATE.lock:
            candidates = list(STATE.tracks.values())

        for t in candidates:
            if t.source is report.source and t.track_id == report.track_id:
                best_id, best_km = t.track_id, 0.0
                break
            # distinct UAS (or emitter-tagged C-ESM) tracks are distinct aircraft —
            # never merge a different hostile ID onto a live track by proximity alone
            if (report.cls == TrackClass.UAS and t.cls == TrackClass.UAS) or \
               (report.source is TrackSource.CESM and t.source is TrackSource.CESM):
                continue
            # a fighter and a drone are never the same object even if close
            if report.cls in (TrackClass.UAS, TrackClass.MILITARY) and \
               t.cls in (TrackClass.UAS, TrackClass.MILITARY) and report.cls != t.cls:
                continue
            d = haversine_km(t.lat, t.lon, report.lat, report.lon)
            if d < best_km:
                best_km = d
                best_id = t.track_id

        if best_id is not None and best_km <= _ASSOC_MAX_KM:
            return self._update(best_id, report, now)
        return self._create(report, now)

    def _create(self, r: RawReport, now: float) -> FusedTrack:
        t = FusedTrack(
            track_id=r.track_id,
            lat=r.lat,
            lon=r.lon,
            alt_ft=r.alt_ft,
            heading_deg=r.heading_deg,
            speed_mps=r.speed_mps,
            cls=r.cls,
            source=r.source,
            emitters=[r.emitter] if r.emitter else [],
            squawk=r.squawk,
            rcs_sqm=r.rcs_sqm,
            first_seen=now,
            last_seen=now,
        )
        STATE.put_track(t)
        return t

    def _update(self, track_id: str, r: RawReport, now: float) -> FusedTrack:
        with STATE.lock:
            t = STATE.tracks.get(track_id)
        if t is None:
            return self._create(r, now)

        # alpha-beta position/velocity smoothing
        if r.speed_mps is not None:
            est_speed = ((1 - _BETA) * (t.speed_mps or r.speed_mps)) + (_BETA * r.speed_mps)
        else:
            est_speed = t.speed_mps
        t.lat = (1 - _ALPHA) * t.lat + _ALPHA * r.lat
        t.lon = (1 - _ALPHA) * t.lon + _ALPHA * r.lon
        t.alt_ft = (1 - _ALPHA) * t.alt_ft + _ALPHA * r.alt_ft
        t.speed_mps = est_speed
        if r.heading_deg is not None:
            t.heading_deg = r.heading_deg
        t.last_seen = now

        if r.emitter and r.emitter not in t.emitters:
            t.emitters.append(r.emitter)
        if r.squawk:
            t.squawk = r.squawk
        if r.rcs_sqm > t.rcs_sqm:
            t.rcs_sqm = r.rcs_sqm

        # classification escalation: military/UAS evidence dominates civil
        if r.cls == TrackClass.UAS and t.cls != TrackClass.UAS:
            t.cls = TrackClass.UAS
        elif r.cls == TrackClass.MILITARY and t.cls in (TrackClass.CIVIL, TrackClass.UNKNOWN):
            t.cls = TrackClass.MILITARY
        STATE.put_track(t)
        STATE.stats["fused_updates"] += 1
        return t

    def reap_stale(self) -> List[str]:
        """Forget tracks that have gone silent beyond the loss horizon."""
        dead: List[str] = []
        now = time.time()
        for t in STATE.snapshot():
            if now - t.last_seen > self.cfg.track_lost_s:
                dead.append(t.track_id)
        for tid in dead:
            STATE.remove_track(tid)
        return dead