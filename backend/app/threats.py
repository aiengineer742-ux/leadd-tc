"""Threat assessment & automatic engagement controller.

Runs continuously. Each sweep:
  1. evaluates every fused track against the geofence volume set
  2. scores threat level from penetration depth / dwell / class / masking
  3. invokes the PlaybookEngine which emits real EffectOrders
  4. issues effect orders to the EffectorPool (real transport)
  5. publishes live state to the websocket hub
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Dict, List, Optional

from .arty import CounterBattery
from .config import Config, GeofenceZone
from .effectors import EffectorPool
from .fusion import FusionEngine
from .models import (
    FusedTrack,
    Incident,
    RawReport,
    ThreatLevel,
    TrackClass,
    ground_dist_to_zone,
)
from .playbooks import PlaybookEngine
from .scanner import ThreatScanner
from .state import STATE

log = logging.getLogger("leadd.threats")

_MASKED_SQUAWKS = {"7500", "7600", "7700", "0000"}


class ThreatController:
    def __init__(self, cfg: Config, fusion: FusionEngine, eff: EffectorPool,
                 playbooks: PlaybookEngine) -> None:
        self.cfg = cfg
        self.fusion = fusion
        self.eff = eff
        self.playbooks = playbooks
        self.cbr = CounterBattery(cfg.reference_zones)
        self.scanner = ThreatScanner(cfg, cfg.reference_zones, self.cbr)

    async def run(self) -> None:
        log.info("threat controller online (autonomous=%s)", self.cfg.autonomous)
        while True:
            try:
                self._sweep()
            except Exception as exc:  # noqa: BLE001
                log.exception("sweep error: %s", exc)
            await asyncio.sleep(self.cfg.sweep_interval_s)

    # --- artillery / bombardment ingest from sensors -------------------------
    def arty_report(self, lat: float, lon: float, caliber: str,
                    bearing: Optional[float] = None, range_km: Optional[float] = None,
                    sensor_lat: Optional[float] = None, sensor_lon: Optional[float] = None) -> None:
        ev = self.cbr.ingest_arty(lat, lon, caliber, bearing, range_km, sensor_lat, sensor_lon)
        if ev is not None and self.cfg.autonomous:
            self._engage_bombardment(ev)

    def cbr_fix(self, lat: float, lon: float, range_km: float, typ: str) -> None:
        ev = self.cbr.ingest_cbr(lat, lon, range_km, typ)
        if ev is not None and self.cfg.autonomous:
            self._engage_bombardment(ev)

    def _engage_bombardment(self, ev) -> None:  # noqa: ANN001
        order = self.playbooks.engage_bombardment(ev)
        if order is not None:
            from .models import Bombardment
            self._issue(order, None)
            log.info("CBR cue %s -> %s origin=%s", order.order_id, order.effector,
                     (round(order.target_lat, 5), round(order.target_lon, 5)))

    def _sweep(self) -> None:
        changed = False
        for t in STATE.snapshot():
            before = (t.threat, t.in_zone)
            self._assess(t)
            after = (t.threat, t.in_zone)
            if before != after:
                changed = True
                self._on_threat_change(t)
            order = self.playbooks.decide(t) if self.cfg.autonomous else None
            if order is not None:
                self._issue(order, t)
            STATE.put_track(t)

        # bombardment clock: age solutions, issue counter-battery cues
        active = self.cbr.time_step()
        for ev in active:
            if ev.status == "FIRING" and ev.origin_lat is not None and ev.cbr_order is None and self.cfg.autonomous:
                self._engage_bombardment(ev)
                changed = True
        STATE.set_bombardments([ev.as_dict() for ev in active if ev.status != "CLEARED"])

        # advanced airspace scanner: artillery <-> the attacker clue / airstrikes / drones
        self.scanner.scan()

        dead = self.fusion.reap_stale()
        for tid in dead:
            changed = True
            log.info("track lost: %s", tid)
            STATE.add_incident(Incident(level="INFO", title="TRACK LOST", detail=f"track {tid} faded (>{self.cfg.track_lost_s}s)"))

        if changed:
            asyncio.get_event_loop().create_task(STATE.hub.broadcast({"type": "state", "data": STATE.public_state()}))

    def _assess(self, t: FusedTrack) -> None:
        scoring: List[tuple] = []
        for zone in self.cfg.reference_zones:
            if not zone.denied:
                continue
            res = ground_dist_to_zone(t.lat, t.lon, t.alt_ft, zone.lat, zone.lon,
                                      zone.radius_km, zone.floor_ft, zone.ceiling_ft)
            if res is not None and res <= 0:
                scoring.append((zone.name, -res))

        if not scoring:
            t.in_zone = None
            t.zone_depth_km = 0.0
            t.threat = ThreatLevel.NONE
            t.violations_s = 0.0
            t.status = "TRACKED"
            return

        scoring.sort(key=lambda x: x[1])  # deepest penetration first
        t.in_zone, depth = scoring[0]
        t.zone_depth_km = depth
        t.status = "VIOLATION"

        # accumulate dwell time in the fence
        if t.threat != ThreatLevel.NONE:
            t.violations_s += self.cfg.sweep_interval_s
        else:
            t.violations_s = self.cfg.sweep_interval_s

        # threat classification
        if t.cls == TrackClass.UAS:
            t.threat = ThreatLevel.CRITICAL
        elif t.squawk in _MASKED_SQUAWKS or not t.squawk or t.source.value in ("PRIMARY_RADAR", "RF_DF"):
            t.threat = ThreatLevel.ALERT if t.violations_s < self.cfg.viol_alert_s else ThreatLevel.CRITICAL
        elif t.violations_s >= self.cfg.viol_alert_s and t.zone_depth_km > 1.0:
            t.threat = ThreatLevel.CRITICAL
        elif t.violations_s >= self.cfg.viol_alert_s * 2:
            t.threat = ThreatLevel.ALERT
        else:
            t.threat = ThreatLevel.WATCH

        # force-critical for fast incursors running silent
        if (t.speed_mps or 0) >= self.cfg.min_incursion_mps and not t.squawk:
            t.threat = ThreatLevel.CRITICAL

    def _on_threat_change(self, t: FusedTrack) -> None:
        if t.threat in (ThreatLevel.ALERT, ThreatLevel.CRITICAL):
            inc = Incident(
                level=t.threat.value,
                title=f"{t.cls.value} AIRSPACE VIOLATION — {t.in_zone}",
                detail=(f"track={t.track_id} src={t.source.value} alt={t.alt_ft:.0f}ft "
                        f"pen={t.zone_depth_km:.1f}km emitters={t.emitters} sqk={t.squawk or '-'}"),
                track_id=t.track_id,
                zone=t.in_zone or "",
            )
            STATE.add_incident(inc)
            if self.playbooks._notify:
                self.playbooks._notify.push(inc)
        elif t.threat == ThreatLevel.NONE:
            STATE.add_incident(Incident(
                level="INFO", title="TRACK CLEARED",
                detail=f"track {t.track_id} left {t.in_zone} / returned to legal posture",
                track_id=t.track_id,
            ))

    def _issue(self, order, track: Optional[FusedTrack]) -> None:  # noqa: ANN001
        STATE.add_order(order)
        log.info("ISSUE %s -> %s (emitters=%s) target=%s",
                 order.kind.value, order.effector,
                 track.emitters if track else "-",
                 (round(order.target_lat, 5), round(order.target_lon, 5)))
        eff = self.eff.pool.get(order.effector)
        if eff is not None:
            asyncio.get_event_loop().create_task(eff.fire(order, track))
        else:
            STATE.order_done(order.order_id, "NO_EFFECTOR")

    def ingest(self, report: RawReport) -> Optional[FusedTrack]:
        return self.fusion.ingest(report)