"""Diagnostic SELF-TEST backfeed.

Completely separate from production. When no real sensor is hooked up it can be
turned on (USE_SIMULATOR=1) to exercise the SAME fusion->threat->playbook->
effector pipeline with synthetic envelopes, so operators can verify the whole
chain before field sensors go live. It emits RawReport objects exactly like a
real sensor bridge. In production AUTONOMOUS deployments this stays OFF.
"""
from __future__ import annotations

import asyncio
import math
import random
import time

from .config import Config
from .models import RawReport, TrackClass, TrackSource
from .threats import ThreatController

_CENTERS = [(33.8938, 35.5018), (34.4367, 35.8497), (33.8000, 35.9500)]


def _bearing(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    import math as _m
    p1 = _m.radians(lat1)
    p2 = _m.radians(lat2)
    dl = _m.radians(lon2 - lon1)
    y = _m.sin(dl) * _m.cos(p2)
    x = _m.cos(p1) * _m.sin(p2) - _m.sin(p1) * _m.cos(p2) * _m.cos(dl)
    return (_m.degrees(_m.atan2(y, x)) + 360.0) % 360.0


class SelfTestBackfeed:
    def __init__(self, cfg: Config, tc: ThreatController) -> None:
        self.cfg = cfg
        self.tc = tc
        random.seed(int(time.time()))

    async def run(self) -> None:
        log_start = time.time()
        t = 0.0
        while True:
            t += 0.1
            # civil traffic on approach lanes
            for i in range(self.cfg.sim_aircraft):
                c = _CENTERS[i % len(_CENTERS)]
                base = 45.0 + (i * 37.0)
                bearing = math.radians(base + t * 2.0)
                lat = c[0] + math.sin(bearing) * 0.09
                lon = c[1] + math.cos(bearing) * 0.14
                squawk = "1200"
                if i % 7 == 0 and (t % 40) < 8:
                    squawk = "7500"
                cls = TrackClass.MILITARY if i % 6 == 0 else TrackClass.CIVIL
                if cls == TrackClass.CIVIL and i % 7 == 0:
                    squawk = "7500"
                self.tc.ingest(RawReport(
                    source=TrackSource.ADSB if cls == TrackClass.CIVIL else TrackSource.CESM,
                    track_id=f"ST-CIV-{i}",
                    lat=lat, lon=lon,
                    alt_ft=5000 + (i * 700),
                    heading_deg=(base + t * 2.0) % 360,
                    speed_mps=70 + (i * 3),
                    squawk=squawk,
                    cls=cls,
                    emitter="ADS-B" if cls == TrackClass.CIVIL else "LINK16",
                ))
            # hostile UAS inbound on a radial
            for i in range(self.cfg.sim_uas):
                c = _CENTERS[i % len(_CENTERS)]
                radial = math.radians(180 + i * 60)
                r = 0.32 - (t * 0.004) % 0.30
                lat = c[0] + math.sin(radial) * r
                lon = c[1] + math.cos(radial) * r
                self.tc.ingest(RawReport(
                    source=TrackSource.RF_DF,
                    track_id=f"ST-UAS-{i}",
                    lat=lat, lon=lon,
                    alt_ft=800 + i * 200,
                    heading_deg=((180 + i * 60) + 180) % 360,
                    speed_mps=18 + i * 2,
                    cls=TrackClass.UAS,
                    emitter=f"UAS/{self.cfg.uas_sweep_bands_mhz[i % len(self.cfg.uas_sweep_bands_mhz)]}",
                ))
            # South Lebanon UAS cluster (watch the SOUTH_LB region live)
            if int(t * 10) % 3 == 0:
                si = int(t * 100) % 3
                self.tc.ingest(RawReport(
                    source=TrackSource.RF_DF,
                    track_id=f"ST-UAS-S{si}",
                    lat=33.41 + si * 0.02 + math.sin(t * 0.7) * 0.01,
                    lon=35.52 + si * 0.02 + math.cos(t * 0.7) * 0.01,
                    alt_ft=500 + si * 120,
                    heading_deg=(90 + si * 40) % 360,
                    speed_mps=16 + si,
                    cls=TrackClass.UAS,
                    emitter="UAS/2414",
                ))
            # combat aircraft on attack profile (LINK16, silent/masked) — central
            if int(t * 10) % 25 == 0:
                self.tc.ingest(RawReport(
                    source=TrackSource.CESM,
                    track_id="ST-ATTACK-C",
                    lat=33.75 + math.sin(t * 0.2) * 0.05,
                    lon=35.42 + math.cos(t * 0.2) * 0.08,
                    alt_ft=9000,
                    heading_deg=85,
                    speed_mps=220,
                    cls=TrackClass.MILITARY,
                    emitter="LINK16",
                    rcs_sqm=2.5,
                ))
            # airstrike inbound SOUTH Lebanon (masked, fast)
            if int(t * 10) % 31 == 0:
                self.tc.ingest(RawReport(
                    source=TrackSource.CESM,
                    track_id="ST-STRIKE-S",
                    lat=33.10 + math.sin(t * 0.15) * 0.04,
                    lon=35.40 + math.cos(t * 0.15) * 0.10,
                    alt_ft=11000,
                    heading_deg=3,
                    speed_mps=260,
                    cls=TrackClass.MILITARY,
                    emitter="MADL",
                    squawk="0000",
                    rcs_sqm=3.0,
                ))
            # airstrike inbound BEQAA (fast, silent)
            if int(t * 10) % 37 == 0:
                self.tc.ingest(RawReport(
                    source=TrackSource.RF_DF,
                    track_id="ST-STRIKE-B",
                    lat=34.65 + math.sin(t * 0.13) * 0.04,
                    lon=36.40 + math.cos(t * 0.13) * 0.10,
                    alt_ft=12000,
                    heading_deg=190,
                    speed_mps=280,
                    cls=TrackClass.MILITARY,
                    emitter="TTNT",
                    rcs_sqm=3.4,
                ))
            # artillery bombardment: acoustic lines from separated sensors
            firing = (int(t) % 45) in range(12, 24)
            if firing and int(t * 10) % 5 == 0:
                ox, oy = 33.42, 35.62
                for sx, sy in ((33.89, 35.50), (33.55, 35.85)):
                    brg = _bearing(sx, sy, ox, oy)
                    self.tc.arty_report(ox, oy, "122MM", brg, None, sx, sy)
                    self.tc.arty_report(ox + 0.01, oy + 0.005, "122MM", brg + 1, None, sx, sy)
            if time.time() - log_start > 30:
                log_start = time.time()
                print("[SELF-TEST] backfeed running (diagnostic only)", flush=True)
            await asyncio.sleep(0.1)