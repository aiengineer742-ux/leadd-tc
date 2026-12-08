"""24/7 Continuous Network-Attack Protector.

A never-ending engagement loop that runs end-to-end with zero user interaction.
It syncs the attack executor with live threat state at PROTECT_FREQ_HZ cycles
per second (default 333 Hz):

* every cycle : scan fused tracks -> determine protected targets -> hold /
  release continuous attacks in-process (no network round-trip per cycle)
* periodic    : probe the hostile C2 link and record EFFECT_VERIFIED /
  LINK_HEALTHY verdicts and packet counts on the dashboard
* self-heals  : if a held session quietly decayed (thread died), the next
  cycle relaunches it; if the victim recovers while a threat is still armed,
  it instantly re-engages

The loop itself never sleeps beyond the 1/HZ period, so protection is
continuous 24/7 while the service is up.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import List, Optional

from .config import Config
from .cyber_range import AttackExecutor, RangeMonitor
from .models import Incident, ThreatLevel
from .state import STATE

log = logging.getLogger("leadd.protector")


class NetAttackProtector:
    def __init__(self, cfg: Config, executor: Optional[AttackExecutor],
                 monitor: Optional[RangeMonitor]) -> None:
        self.cfg = cfg
        self.executor = executor
        self.monitor = monitor
        self.cycles = 0
        self.hz_measured = 0.0
        self.engaged_tracks = 0
        self._verify_counter = 0
        self._bcast_counter = 0
        self._last_verdict: Optional[str] = None
        self._last_drone: Optional[str] = None
        self._last_nav_dev = 0.0
        self._last_aa = 0
        self._last_laser = 0
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    # --- per-cycle autopilot -------------------------------------------------
    def _protected_targets(self) -> List[str]:
        """Targets of every hostile engagement currently active in the fence."""
        if not self.cfg.range_enabled or self.cfg.range_target_host is None:
            return []
        engaged = STATE.has_hostile_in_fence() or bool(STATE.range_hold)
        return [self.cfg.range_target_host] if engaged else []

    def cycle(self) -> None:
        """One autopilot cycle — kept minimal so it meets the target Hz."""
        self.cycles += 1
        if self.executor is None:
            return
        targets = self._protected_targets()
        self.executor.ensure(targets, list(self.cfg.range_target_ports), on=bool(targets))

    def _verify(self) -> None:
        if self.monitor is None:
            return
        res = self.monitor.probe()
        ex = self.executor.status()
        health = float(res.get("healthy_pct", 100.0))
        attack = bool(ex.get("active", False))
        verdict = ("EFFECT_VERIFIED" if (attack and health < self.cfg.range_healthy_pct)
                   else "ATTACKING" if attack
                   else "LINK_HEALTHY" if health >= self.cfg.range_healthy_pct else "DEGRADED")

        # combat-effects verification from the lab units
        cs = self.executor.combat_status()
        drone_mode = str(cs.get("drone", "N/A"))
        nav = cs.get("nav", {}) or {}
        nav_dev = float(nav.get("course_deviation_km", 0.0))
        nav_spoof = bool(nav.get("spoof_active", False))
        aa = int(cs.get("aa_fire_orders", 0))
        laser = int(cs.get("laser_engaged", 0))

        if drone_mode == "FORCED_EXIT" and self._last_drone != "FORCED_EXIT":
            STATE.add_incident(Incident(
                level="CRITICAL", title="DRONE FORCED EXIT — RC TAKEOVER",
                detail="hostile UAS control channel hijacked: RTL/LAND injected; platform driven out of battle",
            ))
        if drone_mode == "DESTROYED" and self._last_drone != "DESTROYED":
            STATE.add_incident(Incident(
                level="CRITICAL", title="HOSTILE AIRFRAME DESTROYED IN FLIGHT",
                detail="terminal counter-air kinetic kill — hostile aircraft/UAS engaged and destroyed in the sky over the protected zone before it could strike",
            ))
        if nav_spoof and nav_dev > 0.5 and self._last_nav_dev <= 0.5:
            STATE.add_incident(Incident(
                level="ALERT", title="GNSS DECEPTION — COURSE DEVIATED",
                detail=f"spoofed nav solution shifts hostile course {nav_dev:.2f} km off truth",
            ))
        if aa > self._last_aa:
            af = cs.get("last_aafire", {}) or {}
            STATE.add_incident(Incident(
                level="CRITICAL", title="COUNTER-AIR FIRE MISSION",
                detail=f"SAM cue tti={af.get('tti_s')}s aim={af.get('aim')} intercept={af.get('intercept_kt')}kt track={af.get('track_id')}",
            ))
        if laser > self._last_laser:
            STATE.add_incident(Incident(level="ALERT", title="LASER DAZZLE ENGAGED",
                                        detail="anti-optics dazzle cued on aircraft/payload"))
        self._last_drone, self._last_nav_dev, self._last_aa, self._last_laser = \
            drone_mode, nav_dev, aa, laser

        STATE.range_status.update({
            "link_health_pct": health,
            "attack_active": attack,
            "packets_sent": int(ex.get("packets_sent", 0)),
            "sessions": int(ex.get("sessions", 0)),
            "cues_recorded": int(ex.get("cues_recorded", 0)),
            "combat": cs,
            "cycles": self.cycles,
            "hz": self.hz_measured,
            "engaged_tracks": self.engaged_tracks,
            "verdict": verdict,
        })
        if verdict in ("EFFECT_VERIFIED", "LINK_HEALTHY") and verdict != self._last_verdict:
            if verdict == "EFFECT_VERIFIED":
                STATE.add_incident(Incident(
                    level="CRITICAL", title="NETWORK ATTACK EFFECT VERIFIED",
                    detail=(f"hostile C2 link disrupted: {STATE.range_status['target']} "
                            f"health {health:.0f}% < gate {self.cfg.range_healthy_pct:.0f}% | "
                            f"{int(ex.get('packets_sent', 0))} pkts"),
                ))
            elif self._last_verdict in ("EFFECT_VERIFIED", "ATTACKING"):
                STATE.add_incident(Incident(
                    level="INFO", title="TARGET LINK RECOVERED",
                    detail=f"hostile C2 link back up ({health:.0f}%) — engagement released",
                ))
        self._last_verdict = verdict

    def _publish(self) -> None:
        self.engaged_tracks = STATE.engaged_track_count()
        now = time.time()
        self.hz_measured = round(self.cycles / max(0.001, now - self._t0), 1)
        STATE.range_status["engaged_tracks"] = self.engaged_tracks
        STATE.range_status["hz"] = self.hz_measured
        STATE.range_status["cycles"] = self.cycles
        # push live to the websocket dashboards
        if self._loop is not None:
            try:
                payload = STATE.public_state()
                self._loop.call_soon_threadsafe(self._bcast, payload)
            except RuntimeError:
                pass

    def _bcast(self, payload: dict) -> None:
        asyncio.create_task(STATE.hub.broadcast(payload))

    # --- threaded runner (24/7, no clicks) ----------------------------------
    async def run(self) -> None:
        self._t0 = time.time()
        self._loop = asyncio.get_running_loop()
        # fast fail-safe: if no executor wired, keep the loop alive but idle
        log.info("protector online @ %d Hz (threaded 24/7, continuous=%s)",
                 self.cfg.protect_freq_hz, self.cfg.protect_enabled)
        threading.Thread(target=self._loop_body, name="net-protector",
                         daemon=True).start()
        threading.Thread(target=self._verify_loop, name="net-protector-verify",
                         daemon=True).start()
        # keep this task alive forever; the daemon threads drive engagement
        await asyncio.Event().wait()

    def _loop_body(self) -> None:
        period = 1.0 / max(1, self.cfg.protect_freq_hz)
        while True:
            t0 = time.perf_counter()
            try:
                self.cycle()
            except Exception as exc:  # noqa: BLE001
                log.exception("protector cycle error: %s", exc)
            elapsed = time.perf_counter() - t0
            remaining = period - elapsed
            if remaining > 0:
                time.sleep(remaining)

    def _verify_loop(self) -> None:
        """Independent verification/publish loop so the Hz autopilot stays lean."""
        interval = max(0.2, (self.cfg.protect_verify_every or 40) / max(1, self.cfg.protect_freq_hz))
        while True:
            try:
                self._verify()
                self._publish()
            except Exception as exc:  # noqa: BLE001
                log.exception("protector verify error: %s", exc)
            time.sleep(interval)