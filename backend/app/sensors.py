"""Real sensor ingestion bridges.

* ADS-B / dump1090-fa: polls an ``aircraft.json`` HTTP endpoint (or local feed)
  and maps every aircraft into the fusion pipeline.
* RF/DF bridge: consumes UDP line-protocol messages from RF direction-finding /
  C-ESM / ADS-B-in-conflict nodes:
      DF,<track_id>,<lat>,<lon>,<alt_ft>,<heading>,<speed_mps>,<emitter>,<rcs>
  and coarse-sector sweeps:
      CESM,<emitter>,<lat>,<lon>,<alt_ft>,<range_km>
* AMQP bridge: consumes JSON envelopes from any fused tactical broker.

All bridges feed RawReport objects into the same ThreatController.ingest()
bottleneck, so the classification / engagement logic is identical regardless
of which physical sensor stood the intercept.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Optional
from urllib import request as urllib_request

from .config import Config
from .fusion import FusionEngine
from .models import RawReport, TrackClass, TrackSource
from .threats import ThreatController

log = logging.getLogger("leadd.sensors")


class ADSBBridge:
    def __init__(self, cfg: Config, tc: ThreatController) -> None:
        self.cfg = cfg
        self.tc = tc

    async def run(self) -> None:
        if not self.cfg.adsb_url:
            log.info("ADS-B bridge idle (no ADSB_URL)")
            return
        log.info("ADS-B bridge online -> %s", self.cfg.adsb_url)
        loop = asyncio.get_running_loop()
        while True:
            try:
                req = urllib_request.Request(self.cfg.adsb_url, headers={"User-Agent": "LeAAD-TC/1.0"})
                body = await loop.run_in_executor(
                    None, lambda: urllib_request.urlopen(req, timeout=6).read()
                )
                data = json.loads(body)
                count = 0
                for a in data.get("aircraft", []):
                    lat = a.get("lat")
                    lon = a.get("lon")
                    if lat is None or lon is None:
                        continue
                    report = RawReport(
                        source=TrackSource.ADSB,
                        track_id="ADSB-" + str(a.get("hex", a.get("icao", "?"))),
                        lat=lat,
                        lon=lon,
                        alt_ft=float(a.get("alt_baro", a.get("altitude", 0)) or 0),
                        heading_deg=a.get("track"),
                        speed_mps=(a.get("gs") or 0) * 0.514444,  # kt -> m/s
                        squawk=str(a.get("squawk", "") or ""),
                        cls=self._classify(a),
                        emitter="ADS-B/XPD" if a.get("tisb") else "ADS-B",
                        rcs_sqm=0.0,
                        extra=a,
                    )
                    self.tc.ingest(report)
                    count += 1
                log.debug("ADS-B: %d aircraft", count)
            except Exception as exc:  # noqa: BLE001
                log.warning("ADS-B poll failed: %s", exc)
            await asyncio.sleep(self.cfg.adsb_poll_s)

    def _classify(self, a: dict) -> TrackClass:
        squawk = str(a.get("squawk", ""))
        cat = str(a.get("category", "")).upper()
        if squawk in ("7500", "7600", "7700") or any("MIL" in k or "MIL" in (a.get(k) or "") for k in ("category", "flight")):
            return TrackClass.MILITARY
        if cat in ("UAS", "UAV", "DRONE") or "UAV" in (a.get("flight") or "").upper():
            return TrackClass.UAS
        return TrackClass.CIVIL


class RFBridge:
    """UDP-consuming bridge for RF / ES / DF sensors."""

    def __init__(self, cfg: Config, tc: ThreatController, host: str = "0.0.0.0", port: int = 50001) -> None:
        self.cfg = cfg
        self.tc = tc
        self.host = host
        self.port = port

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _RFProto(self), local_addr=(self.host, self.port)
        )
        log.info("RF/DF bridge online udp://%s:%d", self.host, self.port)

        # optional pull-mode from a remote bridge URL, if configured
        if self.cfg.rf_sensors_url:
            await self._pull_loop()
        else:
            await asyncio.Event().wait()

    async def _pull_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                req = urllib_request.Request(self.cfg.rf_sensors_url, headers={"User-Agent": "LeAAD-TC/1.0"})
                raw = await loop.run_in_executor(None, lambda: urllib_request.urlopen(req, timeout=6).read())
                for line in raw.decode().splitlines():
                    self.consume(line)
            except Exception as exc:  # noqa: BLE001
                log.warning("RF pull failed: %s", exc)
            await asyncio.sleep(1.0)

    def consume(self, line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        parts = [p.strip() for p in line.split(",")]
        try:
            if parts[0] == "DF" and len(parts) >= 8:
                _, tid, lat, lon, alt, hdg, spd, emitter = parts[:8]
                rcs = float(parts[8]) if len(parts) > 8 else 0.0
                self.tc.ingest(RawReport(
                    source=TrackSource.RF_DF,
                    track_id=tid,
                    lat=float(lat), lon=float(lon), alt_ft=float(alt),
                    heading_deg=float(hdg) if hdg else None,
                    speed_mps=float(spd) if spd else None,
                    cls=TrackClass.MILITARY,
                    emitter=emitter,
                    rcs_sqm=float(rcs),
                ))
            elif parts[0] == "CESM" and len(parts) >= 5:
                _, emitter, lat, lon, alt = parts[:5]
                self.tc.ingest(RawReport(
                    source=TrackSource.CESM,
                    track_id=f"CESM-{emitter}",
                    lat=float(lat), lon=float(lon), alt_ft=float(alt),
                    cls=TrackClass.MILITARY, emitter=emitter,
                ))
            elif parts[0] == "UAS" and len(parts) >= 6:
                _, tid, lat, lon, alt, band = parts[:6]
                self.tc.ingest(RawReport(
                    source=TrackSource.RF_DF,
                    track_id=tid, lat=float(lat), lon=float(lon), alt_ft=float(alt),
                    cls=TrackClass.UAS, emitter=f"UAS/{band}",
                ))
            elif parts[0] == "ARTY" and len(parts) >= 4:
                # ARTY,<lat>,<lon>,<caliber>[,<bearing_deg>[,<range_km>[,<sensor_lat>[,<sensor_lon>]]]]
                _, lat, lon, cal = parts[:4]
                brg = float(parts[4]) if len(parts) > 4 and parts[4] else None
                rng = float(parts[5]) if len(parts) > 5 and parts[5] else None
                slat = float(parts[6]) if len(parts) > 6 and parts[6] else None
                slon = float(parts[7]) if len(parts) > 7 and parts[7] else None
                self.tc.arty_report(float(lat), float(lon), cal, brg, rng, slat, slon)
            elif parts[0] == "SFX" and len(parts) >= 5:
                # SFX,<sensor>,<sensor_lat>,<sensor_lon>,<bearing_deg>[,<caliber>]
                _, snk, slat, slon, brg = parts[:5]
                cal = parts[5] if len(parts) > 5 else "UNKNOWN"
                # mark actual fall: approximate the impact on a 5 km grid line
                from math import radians, cos, sin
                b = radians(float(brg))
                r = 5.0
                mlat = float(slat) + (r / 111.32) * cos(b)
                mlon = float(slon) + (r / (111.32 * max(0.5, cos(radians(float(slat)))))) * sin(b)
                self.tc.arty_report(mlat, mlon, cal, float(brg), None, float(slat), float(slon))
            elif parts[0] == "CBR" and len(parts) >= 5:
                # CBR,<lat>,<lon>,<range_km>,<type>
                _, lat, lon, rng, typ = parts[:5]
                self.tc.cbr_fix(float(lat), float(lon), float(rng), typ or "ARTY")
            else:
                log.debug("unparsed RF line: %s", line)
        except ValueError as exc:
            log.warning("bad RF line: %s (%s)", line, exc)


class _RFProto(asyncio.DatagramProtocol):
    def __init__(self, bridge: RFBridge) -> None:
        self.bridge = bridge

    def datagram_received(self, data, addr) -> None:  # noqa: D102
        self.bridge.consume(data.decode(errors="replace"))


class AMQPBridge:
    def __init__(self, cfg: Config, tc: ThreatController) -> None:
        self.cfg = cfg
        self.tc = tc

    async def run(self) -> None:
        if not self.cfg.amqp_url:
            log.info("AMQP bridge idle (no AMQP_URL)")
            return
        try:
            import aio_pika  # noqa: F401
        except ImportError:
            log.error("AMQP bridge requires aio_pika: pip install aio-pika")
            return
        import aio_pika

        connection = await aio_pika.connect_robust(self.cfg.amqp_url)
        channel = await connection.channel()
        queue = await channel.declare_queue(self.cfg.amqp_queue, durable=True)
        log.info("AMQP bridge online -> %s", self.cfg.amqp_queue)
        async with queue.iterator() as qiter:
            async for message in qiter:
                async with message.process():
                    try:
                        d = json.loads(message.body)
                        self.tc.ingest(RawReport(
                            source=TrackSource(d.get("source", "FUSED")),
                            track_id=d["track_id"],
                            lat=float(d["lat"]), lon=float(d["lon"]),
                            alt_ft=float(d.get("alt_ft", 0)),
                            heading_deg=d.get("heading_deg"),
                            speed_mps=d.get("speed_mps"),
                            cls=TrackClass(d.get("cls", "UNKNOWN")),
                            emitter=d.get("emitter", ""),
                            rcs_sqm=float(d.get("rcs_sqm", 0)),
                            squawk=d.get("squawk", ""),
                        ))
                    except Exception as exc:  # noqa: BLE001
                        log.warning("AMQP consume failed: %s", exc)