"""Shared domain models for the LeAAD-TC system."""
from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class TrackSource(str, Enum):
    ADSB = "ADS-B"
    PRIMARY = "PRIMARY_RADAR"
    RF_DF = "RF_DF"
    OPTIC = "EO/IR"
    CESM = "C-ESM"
    FUSED = "FUSED"
    SELF_TEST = "SELF_TEST"


class TrackClass(str, Enum):
    CIVIL = "CIVIL"
    MILITARY = "MILITARY"
    UAS = "UAS"
    UNKNOWN = "UNKNOWN"


class ThreatLevel(str, Enum):
    NONE = "NONE"
    WATCH = "WATCH"
    ALERT = "ALERT"
    CRITICAL = "CRITICAL"


class EffectKind(str, Enum):
    DETECT = "DETECT"              # sensor re-task / confirmation
    DIFFUSE = "DIFFUSE"            # UAS remote-ID flood / RF sweep
    DETERR = "DETERR"              # directed warning / laser dazzle cue
    NET_DISRUPT = "NET_DISRUPT"    # C2 network disruption
    EW_JAM = "EW_JAM"              # datalink / C2 RF attack
    GNSS_DENY = "GNSS_DENY"        # navigation disruption governor
    GPS_SPOOF = "GPS_SPOOF"        # fabrication/deception of GNSS solution
    SPOOF = "SPOOF"                # IFF/TACAN interrogation deception + ghost track
    SWARM_DISRUPT = "SWARM_DISRUPT"  # multi-band round-robin vs drone swarm
    RTL_FORCE = "RTL_FORCE"        # protocol takeover: force RTL/LAND/KILL on UAS
    LASER = "LASER"                # anti-optics dazzle (aircraft/EO payloads)
    CUED_EW = "CUED_EW"            # cued precision electronic attack
    AA_FIRE = "AA_FIRE"            # counter-air fire mission (SAM, lead-intercept)
    CBR_KINETIC = "CBR_KINETIC"    # counter-battery fire mission cue (artillery)
    KINETIC = "KINETIC"            # kinetic C-UAS cue


@dataclass
class RawReport:
    """A single report from any sensor as it enters the system."""
    source: TrackSource
    track_id: str
    lat: float
    lon: float
    alt_ft: float = 0.0
    heading_deg: Optional[float] = None
    speed_mps: Optional[float] = None
    squawk: str = ""
    cls: TrackClass = TrackClass.UNKNOWN
    emitter: str = ""               # detected RF signature / datalink family label
    rcs_sqm: float = 0.0
    extra: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


@dataclass
class FusedTrack:
    track_id: str
    lat: float
    lon: float
    alt_ft: float
    heading_deg: Optional[float]
    speed_mps: Optional[float]
    cls: TrackClass
    source: TrackSource
    emitters: List[str] = field(default_factory=list)
    squawk: str = ""
    rcs_sqm: float = 0.0
    in_zone: Optional[str] = None
    zone_depth_km: float = 0.0
    threat: ThreatLevel = ThreatLevel.NONE
    violations_s: float = 0.0
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    last_action: float = 0.0
    status: str = "TRACKED"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])

    def age_s(self) -> float:
        return time.time() - self.last_seen

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "track_id": self.track_id,
            "lat": round(self.lat, 6),
            "lon": round(self.lon, 6),
            "alt_ft": round(self.alt_ft, 0),
            "heading_deg": self.heading_deg,
            "speed_mps": round(self.speed_mps, 1) if self.speed_mps else None,
            "speed_kt": round(self.speed_mps * 1.94384, 1) if self.speed_mps else None,
            "cls": self.cls.value,
            "source": self.source.value,
            "emitters": self.emitters,
            "squawk": self.squawk,
            "in_zone": self.in_zone,
            "zone_depth_km": round(self.zone_depth_km, 2),
            "threat": self.threat.value,
            "violations_s": round(self.violations_s, 1),
            "age_s": round(self.age_s(), 1),
            "status": self.status,
        }


@dataclass
class EffectOrder:
    """An armed, cued command sent to an effector."""
    order_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    track_id: str = ""
    kind: EffectKind = EffectKind.DETECT
    effector: str = ""
    target_lat: Optional[float] = None
    target_lon: Optional[float] = None
    params: Dict[str, Any] = field(default_factory=dict)
    issued_s: float = field(default_factory=time.time)
    outcome: str = "PENDING"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "order_id": self.order_id,
            "track_id": self.track_id,
            "kind": self.kind.value,
            "effector": self.effector,
            "target":[self.target_lat, self.target_lon] if self.target_lat is not None else None,
            "params": self.params,
            "issued_s": round(self.issued_s, 2),
            "outcome": self.outcome,
        }


@dataclass
class Bombardment:
    """An artillery/rocket bombardment event: inbound rounds, solved origin,
    impact prediction, and the automatic counter-battery response record."""
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    first_report: float = field(default_factory=time.time)
    last_report: float = field(default_factory=time.time)
    rounds: int = 1
    caliber: str = "UNKNOWN"
    origin_lat: Optional[float] = None
    origin_lon: Optional[float] = None
    origin_confidence: float = 0.0
    impact_marked_lat: Optional[float] = None
    impact_marked_lon: Optional[float] = None
    solution_age_s: float = 0.0
    cbr_order: Optional[str] = None          # order_id of the fired counter-battery cue
    status: str = "WATCH"                    # WATCH | FIRING | CSPND | CLEARED

    def as_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "rounds": self.rounds,
            "caliber": self.caliber,
            "origin": [round(self.origin_lat, 5), round(self.origin_lon, 5)] if self.origin_lat is not None else None,
            "origin_confidence": round(self.origin_confidence, 2),
            "impact": [round(self.impact_marked_lat, 5), round(self.impact_marked_lon, 5)] if self.impact_marked_lat is not None else None,
            "solution_age_s": round(self.solution_age_s, 1),
            "cbr_order": self.cbr_order,
            "status": self.status,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.first_report)),
        }


@dataclass
class Incident:
    incident_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ts: float = field(default_factory=time.time)
    level: str = "INFO"
    title: str = ""
    detail: str = ""
    track_id: str = ""
    zone: str = ""
    orders: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "ts": round(self.ts, 2),
            "level": self.level,
            "title": self.title,
            "detail": self.detail,
            "track_id": self.track_id,
            "zone": self.zone,
            "orders": self.orders,
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ts)),
        }


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


def bearing_deg(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(y, x)) + 360.0) % 360.0


def ground_dist_to_zone(lat: float, lon: float, alt_ft: float, zlat: float, zlon: float, radius_km: float, floor_ft: float, ceiling_ft: float) -> Optional[float]:
    """Negative return = inside volume (counted as horizontal penetration depth in km)."""
    if alt_ft < floor_ft - 50 or alt_ft > ceiling_ft + 50:
        return None
    d = haversine_km(lat, lon, zlat, zlon)
    if d > radius_km:
        return d - radius_km
    return -(radius_km - d)  # penetration depth