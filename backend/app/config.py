"""
Lebanese Autonomous Air-Defense Theater Control (LeAAD-TC) — configuration.

Environment-driven configuration. Every secret, address and effect threshold is
read from the environment so the same image runs in simulation, field trial and
full operational deployment without code changes.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _json_int_list(name: str, default: List[int]) -> List[int]:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return list(default)
    try:
        return [int(x) for x in json.loads(raw)]
    except (ValueError, TypeError, json.JSONDecodeError):
        return list(default)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_list(name: str, default: List[str]) -> List[str]:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return [part.strip() for part in raw.split(",") if part.strip()]


@dataclass
class GeofenceZone:
    """A named volume of airspace with an allowed/denied policy."""

    name: str
    lat: float
    lon: float
    radius_km: float            # horizontal radius from center
    ceiling_ft: float           # upper altitude limit in feet MSL
    floor_ft: float             # lower altitude limit in feet MSL
    denied: bool = True         # True = entry is a violation
    alert_level: str = "CRITICAL"
    responses: List[str] = field(default_factory=lambda: ["DETECT", "DIFFUSE", "DETERR", "CUED_EW"])


@dataclass
class Config:
    # --- Core identity -------------------------------------------------------
    theater_name: str = os.getenv("THEATER_NAME", "LEBANON-AIR-C2")
    theater_lat: float = _env_float("THEATER_LAT", 33.8938)     # approx center of Lebanon
    theater_lon: float = _env_float("THEATER_LON", 35.5018)

    # --- Headless / hands-off automation --------------------------------------
    autonomous: bool = _env_bool("AUTONOMOUS", True)            # auto-execute playbook effects
    auto_arm_sensor_changes: bool = _env_bool("AUTO_ARM", True) # accept sensor changes w/o human
    sweep_interval_s: float = _env_float("SWEEP_INTERVAL_S", 1.0)
    cooldown_s: float = _env_float("COOLDOWN_S", 20.0)          # per-track effect cooldown

    # Airspace reference (Lebanese borders simplified as geofence circles)
    reference_zones: List[GeofenceZone] = field(default_factory=lambda: [
        # ---- core central zones ----
        GeofenceZone("BEIRUT-OPS", 33.8938, 35.5018, 25.0, 20000, 300),
        GeofenceZone("TRIPOLI-OPS", 34.4367, 35.8497, 18.0, 20000, 300),
        GeofenceZone("BAALBEK-WATCH", 34.0058, 36.2181, 22.0, 30000, 500),
        # ---- South Lebanon ----
        GeofenceZone("TYRE-S", 33.2700, 35.2037, 20.0, 20000, 300),
        GeofenceZone("NABATIEH-S", 33.3762, 35.4839, 18.0, 20000, 300),
        GeofenceZone("SIDON-S", 33.5608, 35.3722, 16.0, 20000, 300),
        GeofenceZone("MARJEYOUN-S", 33.3603, 35.5901, 15.0, 20000, 300),
        # ---- Beqaa / eastern border ----
        GeofenceZone("BEKAA-VALLEY", 33.8000, 35.9500, 30.0, 30000, 500),
        GeofenceZone("QAA-BORDER", 34.1900, 36.3500, 12.0, 30000, 500),
        GeofenceZone("HERMEL-BORDER", 34.4600, 36.4000, 12.0, 30000, 500),
        # ---- full-Lebanon national watch shell (surveillance, no auto-engage) ----
        GeofenceZone("LEBANON-NATIONAL", 33.8500, 35.8500, 100.0, 30000, 200, denied=False, alert_level="WATCH"),
    ])

    # --- Sensor ingest ----------------------------------------------------------
    # Production default is REAL sensors only. SIM_BACKFEED is a diagnostic
    # self-test that injects synthetic envelopes through the SAME production
    # pipeline so the whole chain can be verified before field hookup.
    use_simulator: bool = _env_bool("USE_SIMULATOR", False)
    # dump1090-fa style HTTP JSON endpoint (aircraft.json) feeding civil tracks
    adsb_url: str = os.getenv("ADSB_URL", "")
    adsb_poll_s: float = _env_float("ADSB_POLL_S", 2.0)
    # Generic RF/DSA sensor bridge: each line "label,lat,lon,azimuth_deg,range_km"
    rf_sensors_url: str = os.getenv("RF_SENSORS_URL", "")
    # RabbitMQ/AMQP bus for fused tactical tracks (JSON envelopes)
    amqp_url: str = os.getenv("AMQP_URL", "")
    amqp_queue: str = os.getenv("AMQP_QUEUE", "le-add.tracks")

    # --- Threat gate thresholds ---------------------------------------------------
    viol_alert_s: float = _env_float("VIOL_ALERT_S", 3.0)       # seconds inside fence before alert
    track_lost_s: float = _env_float("TRACK_LOST_S", 45.0)       # fade a track after Ns silence
    sqk_mask: List[str] = field(default_factory=lambda: _env_list("SQK_MASK", ["7500", "7600", "7700", "0000"]))
    min_incursion_mps: float = _env_float("MIN_INCURSION_MPS", 18.0)  # ~35 kt

    # --- Network / electronic attack envelope --------------------------------------
    # Actual emission frequencies, hop tables and waveforms are classified and are
    # loaded at runtime from CRYPTO_JSON (a protected vault file). If absent the
    # system runs in "RAM-DEPLOY" mode: envelope established at boot via recipe.
    crypto_json: str = os.getenv("CRYPTO_JSON", "")
    # Datalink families to attack in priority order (Link16/MADL/JTIDS carriers etc).
    target_datalinks: List[str] = field(default_factory=lambda: _env_list("TARGET_DATALINKS", [
        "LINK16", "MADL", "JTIDS", "TTNT", "SATCOM-KU", "4G/5G-C2", "DOWNLINK-C"
    ]))
    # Effect cueing latency budget (ms) from decision to effector command.
    cue_budget_ms: int = _env_int("CUE_BUDGET_MS", 250)
    # UAS remote-control / video band default centre frequencies to schedule sweep
    uas_sweep_bands_mhz: List[str] = field(default_factory=lambda: _env_list("UAS_SWEEP_BANDS_MHZ", ["2414", "2430", "2465", "5100", "5800"]))
    # GNSS counter-UAS governor: 0=off,1=L1 only,2=L1/L2,3=all constellations
    gnss_governor: int = _env_int("GNSS_GOVERNOR", 1)

    # --- Effectors ----------------------------------------------------------------
    # Each effector: "id,kind,lat,lon,power_w,protocol,endpoint"
    # Default endpoints point at the LOCAL cyber range (127.0.0.1:9090), so the
    # NET_DISRUPT rung really performs in the lab. In production replace these
    # with your field EW / C-UAS / artillery / network appliances.
    effectors: List[str] = field(default_factory=lambda: _env_list("EFFECTORS", [
        "EW1,RF_JAM,33.8938,35.5018,800,http,http://127.0.0.1:9090/cmd",
        "EW2,RF_JAM,34.4367,35.8497,800,http,http://127.0.0.1:9090/cmd",
        "EW3,GNSS_JAM,33.2700,35.2037,250,http,http://127.0.0.1:9090/cmd",
        "CU1,CUAS_KINETIC,33.8938,35.5018,150,http,http://127.0.0.1:9090/cmd",
        "GEOD1,GEO_FENCE,33.8938,35.5018,0,policy,internal",
        "NET1,NETDISRUPT,33.8938,35.5018,0,http,http://127.0.0.1:9090/cmd",
        "AB1,ARTY,33.8938,35.5018,0,http,http://127.0.0.1:9090/cmd",
        "LAS1,LASER,33.8938,35.5018,60,http,http://127.0.0.1:9090/cmd",
        "SAM1,AA,33.8938,35.5018,0,http,http://127.0.0.1:9090/cmd",
    ]))
    effector_timeout_s: float = _env_float("EFFECTOR_TIMEOUT_S", 4.0)

    # --- Cyber range (closed lab for the network-attack rung) --------------------
    range_enabled: bool = _env_bool("RANGE_ENABLED", True)
    range_victim_tcp: int = _env_int("RANGE_VICTIM_TCP", 17000)
    range_victim_udp: int = _env_int("RANGE_VICTIM_UDP", 17001)
    range_victim_health: int = _env_int("RANGE_VICTIM_HEALTH", 17002)
    range_executor_port: int = _env_int("RANGE_EXECUTOR_PORT", 9090)
    range_target_host: str = os.getenv("RANGE_TARGET_HOST", "127.0.0.1")
    range_target_ports: List[int] = field(default_factory=lambda: _json_int_list("RANGE_TARGET_PORTS", [17000, 17001]))
    range_ttl_s: float = _env_float("RANGE_TTL_S", 60.0)
    range_healthy_pct: float = _env_float("RANGE_HEALTHY_PCT", 70.0)

    # --- Continuous network-attack protector --------------------------------------
    protect_enabled: bool = _env_bool("PROTECT_ENABLED", True)      # 24/7 autonomous
    protect_freq_hz: int = _env_int("PROTECT_FREQ_HZ", 444)         # cycles per second
    protect_verify_every: int = _env_int("PROTECT_VERIFY_EVERY", 40)
    protect_bcast_every: int = _env_int("PROTECT_BCAST_EVERY", 160)

    # --- Notification ---------------------------------------------------------------
    notify_webhook: str = os.getenv("NOTIFY_WEBHOOK", "")       # generic POST {event,payload}
    notify_webhook_headers: Dict[str, str] = field(default_factory=lambda: _json_or({}, "NOTIFY_WEBHOOK_HEADERS"))
    telegram_bot_token: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    telegram_chat_id: str = os.getenv("TELEGRAM_CHAT_ID", "")
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = _env_int("SMTP_PORT", 587)
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_pass: str = os.getenv("SMTP_PASS", "")
    smtp_from: str = os.getenv("SMTP_FROM", "")
    smtp_to: str = os.getenv("SMTP_TO", "")

    # --- Serving ---------------------------------------------------------------------
    http_host: str = os.getenv("HTTP_HOST", "0.0.0.0")
    http_port: int = _env_int("HTTP_PORT", 8080)
    frontend_dir: str = os.getenv("FRONTEND_DIR", "../frontend")
    api_key: str = os.getenv("API_KEY", "leadd-ops-key-change-me")

    # --- Simulation ------------------------------------------------------------------
    sim_aircraft: int = _env_int("SIM_AIRCRAFT", 14)
    sim_uas: int = _env_int("SIM_UAS", 6)

    # --- Internal runtime ---------------------------------------------------------
    violations: List[Dict[str, Any]] = field(default_factory=list, repr=False)

    # derived
    zones_by_name: Dict[str, GeofenceZone] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self.zones_by_name = {z.name: z for z in self.reference_zones}


def _json_or(default: Any, env_name: str) -> Any:
    raw = os.getenv(env_name)
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def load_config() -> Config:
    cfg = Config()
    # Allow zones to be overridden wholesale via JSON for field localization.
    zones_raw = os.getenv("REFERENCE_ZONES_JSON")
    if zones_raw:
        try:
            data = json.loads(zones_raw)
            cfg.reference_zones = [GeofenceZone(**z) for z in data]
            cfg.zones_by_name = {z.name: z for z in cfg.reference_zones}
        except Exception:  # noqa: BLE001
            pass
    return cfg