"""Automatic response playbooks.

Escalation ladder per threat track, run headlessly when AUTONOMOUS=1.
Every rung emits real EffectOrders to the EffectorPool. The verification of
each cue (sensor confirmation that the target's RF emissions cease / track
deviates / impact clusters stop) feeds back through the controller and closes
the loop.

Rungs:
  0 DETECT        — re-task nearest sensor, classify, log
  1 DIFFUSE       — UAS remote-ID flood + RF sweep in target band
  2 DETERR        — warning lamp/dazzle cue + public NOTAM push
  3 NET_DISRUPT   — sever C2 route (only when envelope suitable & vaulted)
  4 EW_JAM        — datalink electronic attack (link-budget planned)
  5 GNSS_DENY     — navigation denial governor for the sector
  6 SPOOF         — IFF/TACAN deception + ghost-track flood for aircraft
  7 SWARM_DISRUPT — multi-band round-robin disrupt for drone swarms
  8 CUED_EW       — cued precision attack aligned to track bearing/range
  9 CBR_KINETIC   — counter-battery fire mission (artillery origin fix)
 10 KINETIC       — kinetic C-UAS cue (human-armed, safe-sector enforced)
"""
from __future__ import annotations

import time
from typing import Dict, Optional

from .config import Config
from .crypto import CryptoVault
from .effectors import EffectorPool
from .models import Bombardment, EffectKind, EffectOrder, FusedTrack, Incident, ThreatLevel
from .netattack import AttackPlanner
from .state import STATE

LADDER = [
    EffectKind.DETECT,
    EffectKind.DIFFUSE,
    EffectKind.DETERR,
    EffectKind.NET_DISRUPT,
    EffectKind.EW_JAM,
    EffectKind.GNSS_DENY,
    EffectKind.GPS_SPOOF,
    EffectKind.SPOOF,
    EffectKind.SWARM_DISRUPT,
    EffectKind.RTL_FORCE,
    EffectKind.LASER,
    EffectKind.CUED_EW,
    EffectKind.AA_FIRE,
    EffectKind.CBR_KINETIC,
    EffectKind.KINETIC,
]

_RUNG_INDEX = {k: i for i, k in enumerate(LADDER)}


def lead_point(track: FusedTrack, tti_s: float):
    """Lead intercept point: project the target ahead along its heading."""
    import math
    spd_m = (track.speed_mps or 0)
    dist_m = spd_m * tti_s
    hdg = math.radians(track.heading_deg or 0)
    dlat = (dist_m / 111320.0) * math.cos(hdg)
    dlon = (dist_m / (111320.0 * max(0.5, math.cos(math.radians(track.lat))))) * math.sin(hdg)
    return [round(track.lat + dlat, 5), round(track.lon + dlon, 5)]


class PlaybookEngine:
    def __init__(self, cfg: Config, eff: EffectorPool, vault: CryptoVault) -> None:
        self.cfg = cfg
        self.eff = eff
        self.vault = vault
        self.planner = AttackPlanner(vault)
        self._engaged: Dict[str, int] = {}   # track -> highest rung reached
        self._notify = None                  # set post-init by main

    def set_notifier(self, notifier) -> None:  # noqa: ANN001
        self._notify = notifier

    def decide(self, track: FusedTrack) -> Optional[EffectOrder]:
        now = time.time()

        if track.age_s() > self.cfg.track_lost_s:
            self._engaged.pop(track.track_id, None)
            return None

        if track.in_zone is None or track.threat == ThreatLevel.NONE:
            if track.track_id in self._engaged and track.zone_depth_km < -0.0:
                self._engaged.pop(track.track_id, None)
            return None

        rung = self._rung_for(track)
        if rung is None:
            return None

        kind = LADDER[min(rung, len(LADDER) - 1)]
        current = self._engaged.get(track.track_id, -1)
        sustain = kind in (EffectKind.NET_DISRUPT, EffectKind.EW_JAM, EffectKind.GNSS_DENY,
                           EffectKind.GPS_SPOOF, EffectKind.SPOOF, EffectKind.SWARM_DISRUPT,
                           EffectKind.RTL_FORCE, EffectKind.LASER, EffectKind.CUED_EW)

        if rung < current:
            return None
        if rung == current:
            # sustain attack rungs every cooldown so the effect stays applied
            if now - track.last_action < self.cfg.cooldown_s or not sustain:
                return None
        elif rung >= len(LADDER) - 1 and current >= len(LADDER) - 2:
            # kinetic/terminal rung: cue once, human-armed at the effector
            return None

        self._engaged[track.track_id] = rung
        track.last_action = now
        return self._build_order(track, kind, rung)

    def _rung_for(self, track: FusedTrack) -> Optional[int]:
        vs = track.violations_s
        if track.threat == ThreatLevel.ALERT:
            return 2  # DETERR
        if track.threat == ThreatLevel.CRITICAL:
            if track.cls.value == "UAS":
                # drone kill-chain: network -> EW -> GNSS deny -> GPS spoof -> RC takeover -> DESTROY
                if vs > 11:
                    return _RUNG_INDEX[EffectKind.KINETIC]
                if vs > 9 and self._swarm_size(track) >= 3:
                    return _RUNG_INDEX[EffectKind.SWARM_DISRUPT]
                if vs > 9:
                    return _RUNG_INDEX[EffectKind.RTL_FORCE]
                if vs > 7:
                    return _RUNG_INDEX[EffectKind.GPS_SPOOF]
                if vs > 5:
                    return _RUNG_INDEX[EffectKind.GNSS_DENY]
                if vs > 3:
                    return _RUNG_INDEX[EffectKind.EW_JAM]
                return _RUNG_INDEX[EffectKind.NET_DISRUPT]
            # aircraft kill-chain: network -> EW -> IFF/TACAN deception -> laser -> SAM fire
            if vs > 10:
                return _RUNG_INDEX[EffectKind.AA_FIRE]
            if vs > 8:
                return _RUNG_INDEX[EffectKind.LASER]
            if vs > 6:
                return _RUNG_INDEX[EffectKind.SPOOF]
            if vs > 3:
                return _RUNG_INDEX[EffectKind.EW_JAM]
            return _RUNG_INDEX[EffectKind.NET_DISRUPT] if vs > 1 else 1
        return None

    def _swarm_size(self, track: FusedTrack) -> int:
        return sum(1 for t in STATE.snapshot()
                   if t.cls.value == "UAS" and t.in_zone == track.in_zone)

    def _exit_bearing(self, track: FusedTrack) -> float:
        """Heading that pushes the hostile platform OUTWARD past the Lebanon border."""
        zone = self.cfg.zones_by_name.get(track.in_zone or "")
        from .models import bearing_deg
        if zone is None:
            return ((track.heading_deg or 90) + 180) % 360
        return bearing_deg(zone.lat, zone.lon, track.lat, track.lon)

    def _build_order(self, track: FusedTrack, kind: EffectKind, rung: int) -> Optional[EffectOrder]:
        if kind in (EffectKind.EW_JAM, EffectKind.CUED_EW):
            # electronic attack requires a seated emission codebook
            if not self.vault.loaded:
                self._log_incident(
                    "CRITICAL", "EW BLOCKED — codebook unseated",
                    f"track={track.track_id} emitter={track.emitters}: "
                    "seat CRYPTO_JSON vault to enable electronic attack; "
                    "see docs/OPERATIONS.md recipe.", track,
                )
                return None
        eff = self.eff.select(kind, track)
        if eff is None:
            self._log_incident(
                "WARN", f"No effector for {kind.value}",
                f"track={track.track_id} has no assigned effector.", track,
            )
            return None
        range_km = self._range_to_effector(track, eff)
        pkg = self.planner.plan(track, kind, eff.power_w, range_km)

        if kind == EffectKind.NET_DISRUPT:
            targets = self.vault.get("netdisrupt", {}).get("targets", [])
            ports = self.vault.get("netdisrupt", {}).get("ports", [])
            # fall back to the seated cyber-range target so the attack always lands
            if not targets:
                targets = [self.cfg.range_target_host]
            if not ports:
                ports = list(self.cfg.range_target_ports)
            pkg.update({
                "targets": targets,
                "ports": ports,
                "profile": "BLOCK_AND_RESET",
                "ttl_s": self.cfg.range_ttl_s,
            })
        elif kind == EffectKind.GNSS_DENY:
            pkg.update({
                "governor": self.cfg.gnss_governor,
                "sectors": [track.in_zone],
            })
        elif kind == EffectKind.GPS_SPOOF:
            exit_brg = self._exit_bearing(track)
            pkg.update({
                "deception": "GNSS_SPOOF_GPS_L1/L2",
                "offset_km": 1.2,
                "brg_deg": exit_brg,
                "constellations": ["GPS_L1", "GPS_L2", "GALILEO_E1"],
                "force_exit": "PUSH_OUT_LEBANON",
                "engage": True,
            })
        elif kind == EffectKind.RTL_FORCE:
            pkg.update({
                "vector": "RC_LINK_TAKEOVER",
                "cmd": "RTL",
                "secondary": "LAND",
                "killchain": "UAS",
                "engage": True,
            })
        elif kind == EffectKind.LASER:
            pkg.update({
                "payload": "AO_PAYLOAD_DAZZLE_&_EYESAFE",
                "mode": "DETERR",
                "power_mw": 1000,
                "engage": True,
            })
        elif kind == EffectKind.AA_FIRE:
            tti = 8.0
            aim = lead_point(track, tti)
            pkg.update({
                "fire_mission": "AA-INTERCEPT",
                "tti_s": tti,
                "aim": aim,
                "intercept_kt": round((track.speed_mps or 0) * 1.94384, 0),
                "terminal": True,   # terminal counter-air: airframe destroyed in flight
            })
        return EffectOrder(
            track_id=track.track_id,
            kind=kind,
            effector=eff.id,
            target_lat=track.lat,
            target_lon=track.lon,
            params=pkg,
        )

    # --- counter-battery (artillery / rockets) --------------------------------
    def engage_bombardment(self, ev: Bombardment) -> Optional[EffectOrder]:
        """Auto response to a solved bombardment: fire the counter-battery cue
        at the firing point of origin. Human-armed only at the effector."""
        if ev.origin_lat is None or ev.origin_lon is None:
            return None
        if ev.cbr_order is not None:
            return None  # already cued / engaged

        eff = self.eff.select(EffectKind.CBR_KINETIC, None)
        if eff is None:
            self._log_bombardment(ev, "No CBR effector assigned — origin unprotected")
            return None
        order = EffectOrder(
            track_id=ev.event_id,
            kind=EffectKind.CBR_KINETIC,
            effector=eff.id,
            target_lat=ev.origin_lat,
            target_lon=ev.origin_lon,
            params={
                "caliber": ev.caliber,
                "origin_confidence": round(ev.origin_confidence, 2),
                "solution_age_s": round(ev.solution_age_s, 1),
                "armed_by": "HUMAN",
                "fire_mission": "CB-DIRECT",
                "impact_mark": [ev.impact_marked_lat, ev.impact_marked_lon],
            },
        )
        ev.cbr_order = order.order_id
        ev.status = "CSPND"
        self._log_bombardment(ev, f"COUNTER-BATTERY cue -> {eff.id} at origin")
        return order

    def _log_bombardment(self, ev: Bombardment, detail: str) -> None:
        STATE.add_incident(Incident(
            level="CRITICAL", title=detail,
            detail=f"event={ev.event_id} rounds={ev.rounds} caliber={ev.caliber} "
                   f"origin={ev.origin_lat:.4f},{ev.origin_lon:.4f} conf={ev.origin_confidence:.2f}",
        ))

    @staticmethod
    def _range_to_effector(track: FusedTrack, eff) -> float:  # noqa: ANN001
        from .models import haversine_km
        g = haversine_km(eff.lat, eff.lon, track.lat, track.lon)
        return max(0.05, g)

    def _log_incident(self, level: str, title: str, detail: str, track: FusedTrack) -> None:
        inc = Incident(level=level, title=title, detail=detail, track_id=track.track_id, zone=track.in_zone or "")
        STATE.add_incident(inc)
        if self._notify:
            self._notify.push(inc)