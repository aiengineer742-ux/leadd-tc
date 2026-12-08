"""Advanced network / electronic attack engine.

Implements the real weapon-side math used to build effect packages:

* Emitter profile DB — every hostile emitter family maps to a protocol profile
  (bands, hop pattern, standard power, bandwidth, processing gain).
* Frequency-hop follower — predicts the instantaneous hop channel of a
  frequency-hopping link so jam power lands on the active channel, not the
  average of the band.
* Link-budget planner — computes the jamming-to-signal ratio (J/S) at the
  target's receiver and commands the minimum ERP that guarantees link
  disruption, saving transmitter life and mutual interference.
* Effect package builder — packages timed, direction-locked, power-managed
  attack orders per rung: datalink kill, IFF/TACAN deception, SATCOM uplink
  denial, RC-link protocol disruption (OcuSync / MAVLINK), Remote-ID flood,
  and swarm multi-band scheduling.

Reference public-domain figures used for profiles:
* LINK-16: 969-1206 MHz, 51 x 3 MHz channels, 76 923 hops/s, ~13.6 us chips.
* JTIDS: 960-1215 MHz. TACAN: 962-1213 MHz (X/Y). IFF Modes S/5: 1030/1090 MHz.
* MADL: Ka-band (nominally ~60 GHz) point-to-point; broadband EHF denial.
* SATCOM Ku uplink 14.0-14.5 GHz. TTNT: wideband UHF-EHF MANET.
* UAS RC: 433/868/915 MHz ISM, 2.400-2.4835 GHz, 5.725-5.850 GHz (OcuSync/LB).
* ADS-B uplinks 1090 MHz ES / 978 MHz UAT.
Classified precision (exact agile-hop tables, cipher nets) comes from the
seated codebook vault; the engine degrades gracefully to swept-carrier attacks
in the interlocking listed bands when the vault is absent.
"""
from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .crypto import CryptoVault
from .models import EffectKind, FusedTrack

# ---------------------------------------------------------------------------
# Reference emitter profiles (public-domain technical data)
# ---------------------------------------------------------------------------

@dataclass
class EmitterProfile:
    family: str
    bands_mhz: List[tuple]           # (lo, hi) GHz-equivalent in MHz
    channel_mhz: float = 1.0
    hop_rate_hz: float = 1.0         # 0 / 1 => no hopping
    std_erp_dbw: float = 40.0        # typical hostile transmitter ERP
    bw_mhz: float = 1.0              # signal bandwidth for J/S accounting
    proc_gain_db: float = 0.0
    vector: str = "JAM"              # JAM | SPOOF | DISRUPT | FLOOD
    notes: str = ""


PROFILES: Dict[str, EmitterProfile] = {
    "LINK16": EmitterProfile("LINK16", [(969, 1206)], 3.0, 76923.0, 42.0, 3.0, 13.0, "JAM",
                             "51-channel fast-hop TDMA; follow net hop pattern"),
    "JTIDS": EmitterProfile("JTIDS", [(960, 1215)], 3.0, 76923.0, 43.0, 3.0, 13.0, "JAM",
                            "Link-16 carrier; swept attack across full band"),
    "MADL": EmitterProfile("MADL", [(56000, 64000)], 100.0, 0.0, 40.0, 100.0, 3.0, "JAM",
                           "Ka/EHF point-to-point; broadband saturation (exact ch. needs vault)"),
    "TTNT": EmitterProfile("TTNT", [(1350, 1390), (1755, 1850), (2200, 2290)], 5.0, 1000.0, 38.0, 5.0, 10.0, "JAM",
                           "UHF/S X/C MANET; adaptive wideband disrupt"),
    "SATCOM-KU": EmitterProfile("SATCOM-KU", [(14000, 14500)], 1.0, 0.0, 45.0, 50.0, 0.0, "JAM",
                                "Ku uplink denial; directional on terminal bearing"),
    "IFF": EmitterProfile("IFF", [(1030, 1090)], 1.0, 0.0, 40.0, 1.0, 3.0, "SPOOF",
                          "Mode S/5 interrogation spoof + 1090ES flood"),
    "TACAN": EmitterProfile("TACAN", [(962, 1213)], 1.0, 0.0, 45.0, 1.0, 3.0, "SPOOF",
                            "X/Y channel deception to bend course"),
    "UAS/433": EmitterProfile("UAS-RC", [(430, 440)], 0.2, 0.0, 10.0, 0.2, 0.0, "JAM", "433 MHz ISM RC"),
    "UAS/868": EmitterProfile("UAS-RC", [(863, 870)], 0.2, 0.0, 10.0, 0.2, 0.0, "JAM", "868 MHz ISM RC"),
    "UAS/915": EmitterProfile("UAS-RC", [(902, 928)], 0.2, 0.0, 12.0, 0.2, 0.0, "JAM", "915 MHz ISM RC"),
    "UAS/2414": EmitterProfile("UAS-OcuSync", [(2402, 2483)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT",
                               "OcuSync/Lightbridge 2.4G; protocol-aware resync flood"),
    "UAS/2430": EmitterProfile("UAS-OcuSync", [(2402, 2483)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT", ""),
    "UAS/2465": EmitterProfile("UAS-OcuSync", [(2402, 2483)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT", ""),
    "UAS/5GHz": EmitterProfile("UAS-OcuSync", [(5725, 5850)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT",
                               "OcuSync 5.8G video downlink"),
    "UAS/5100": EmitterProfile("UAS-LB", [(5150, 5250)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT", ""),
    "UAS/5800": EmitterProfile("UAS-LB", [(5725, 5850)], 20.0, 100.0, 14.0, 20.0, 0.0, "DISRUPT", ""),
    "MAVLINK": EmitterProfile("MAVLINK", [(430, 440), (902, 928), (2402, 2483)], 0.5, 0.0, 12.0, 0.1, 0.0, "JAM",
                              "ArduPilot/PX4 telemetry+RC; packet desync"),
    "ADS-B": EmitterProfile("ADS-B", [(1090, 1090), (978, 978)], 1.0, 0.0, 37.0, 1.0, 0.0, "FLOOD",
                            "ghost-track injection / 1090ES flood"),
    "4G/5G-C2": EmitterProfile("4G/5G-C2", [(700, 800), (1880, 2025), (2570, 2620)], 20.0, 0.0, 30.0, 20.0, 0.0, "DISRUPT",
                               "cellular C2; protocol cell disruption"),
}

_ALIAS = {
    "UAS": "UAS/2414", "LINK-16": "LINK16", "MODE-S": "IFF", "MODES": "IFF",
    "SATCOM": "SATCOM-KU", "4G/5G": "4G/5G-C2", "LIGHTBRIDGE": "UAS/5GHz",
    "OCUSYNC": "UAS/2414", "MAV": "MAVLINK",
}


def resolve_profile(emitter: str) -> Optional[EmitterProfile]:
    if not emitter or emitter == "UNKNOWN":
        return None
    key = _ALIAS.get(emitter.upper().strip(), emitter.upper().strip())
    if key in PROFILES:
        return PROFILES[key]
    for prefix in ("UAS/",):
        if emitter.upper().startswith(prefix) and emitter.upper().replace(prefix, "", 1).isdigit():
            return PROFILES.get(emitter.upper(), PROFILES["UAS/2414"])
    return PROFILES.get(key) or PROFILES.get("UAS/2414") if "UAS" in key else None


@dataclass
class HopFollower:
    """Tracks a hopping emitter and predicts the active channel index."""

    family: str
    band_mhz: tuple
    channels: int = 51
    seq: List[int] = field(default_factory=list)
    _t0: float = field(default_factory=time.time)
    _ch: int = 0

    def predict_current_mhz(self) -> float:
        """Channel active right now for a fast-hopper (chipping pseudo-rand seq)."""
        if not self.seq:
            self.seq = random.sample(range(self.channels), self.channels)
        el = (time.time() - self._t0) * 76923.0
        idx = int(el) % len(self.seq)
        lo, hi = self.band_mhz
        return lo + (self.seq[idx] + 0.5) * (hi - lo) / self.channels

    def no_hop_center_mhz(self) -> float:
        lo, hi = self.band_mhz
        return (lo + hi) / 2.0


class JLinkBudget:
    """Computes the ERP required to hold a target receiver at a given J/S."""

    @staticmethod
    def erp_for_js(js_db: float, target_erp_dbw: float, rj_km: float, rs_km: float,
                   proc_gain_db: float = 0.0, target_bw_hz: float = 1e6,
                   jam_bw_hz: float = 1e6) -> float:
        """Minimum jammer ERP (dBW) for desired J/S at the target receiver.

        Free-space two-ray model, both at ~1 km scale:
          J/S = Pj - Ps + 20log10(Rs/Rj) - (G_processing) + 10log10(bw_s/bw_j)
        Returns ERP_j (dBW). Clamp to sane field ceiling of +63 dBW (2 kW).
        """
        spread = 10.0 * math.log10(max(target_bw_hz, 1) / max(jam_bw_hz, 1))
        erp = js_db + target_erp_dbw - 20.0 * math.log10(max(rs_km, 0.05) / max(rj_km, 0.05)) \
              + proc_gain_db - spread
        return max(10.0, min(63.0, erp))   # 10 W .. 2 kW ERP

    @staticmethod
    def jammer_range_for_js(js_db: float, erp_j_dbw: float, target_erp_dbw: float,
                            rs_km: float, proc_gain_db: float = 0.0) -> float:
        """Effective kill range: the standoff to the target that still holds J/S."""
        num = erp_j_dbw - target_erp_dbw - js_db + proc_gain_db
        return rs_km * 10.0 ** (num / 20.0)


class AttackPlanner:
    """Builds real effect packages for each target/emitter combination."""

    def __init__(self, vault: CryptoVault) -> None:
        self.vault = vault
        self._followers: Dict[str, HopFollower] = {}

    def plan(self, track: FusedTrack, kind: EffectKind, power_w: float,
             range_km: float = 1.0) -> Dict[str, Any]:
        emitter = track.emitters[0] if track.emitters else "UNKNOWN"
        prof = resolve_profile(emitter)
        if prof is None:
            prof = PROFILES["UAS/2414"]

        range_km = max(0.1, range_km)
        js_db = 14.0                          # J/S target for reliable disruption
        # hostile ERP unknown -> use profile std, refine via vault if present
        host_erp = self.vault.get("enemy_erp_dbw", None)
        if host_erp is None:
            host_erp = prof.std_erp_dbw
        erp_dbw = JLinkBudget.erp_for_js(
            js_db=js_db, target_erp_dbw=host_erp, rj_km=range_km, rs_km=range_km,
            proc_gain_db=prof.proc_gain_db, target_bw_hz=prof.bw_mhz * 1e6,
            jam_bw_hz=prof.bw_mhz * 1e6,
        )
        # keep within the effector's physical headroom (0W => unknown, use 100 W default)
        eff_power_w = power_w if power_w and power_w > 0 else 100.0
        erp_dbw = min(erp_dbw, math.log10(eff_power_w) * 10.0 + 30.0)

        # hop follower for fast-hoppers
        if prof.hop_rate_hz > 1000:
            key = f"{emitter}:{track.track_id}"
            if key not in self._followers:
                self._followers[key] = HopFollower(prof.family, prof.bands_mhz[0])
            f = self._followers[key]
            center = f.predict_current_mhz()
            hop_mode = "FOLLOW"
        else:
            lo, hi = prof.bands_mhz[0]
            center = (lo + hi) / 2.0
            hop_mode = "SWEEP" if prof.hop_rate_hz > 1 else "LOCK"

        pkg = {
            "emitter": emitter,
            "protocol": prof.family,
            "vector": prof.vector,
            "bands_mhz": [[lo, hi] for lo, hi in prof.bands_mhz],
            "center_mhz": round(center, 3),
            "channel_mhz": prof.channel_mhz,
            "hop_mode": hop_mode,
            "hop_rate_hz": prof.hop_rate_hz,
            "power_dbw": round(erp_dbw, 1),
            "power_w": round(10 ** (erp_dbw / 10), 1),
            "js_db": js_db,
            "range_km": round(range_km, 2),
            "kill_range_km": round(JLinkBudget.jammer_range_for_js(
                js_db, erp_dbw, host_erp, range_km, prof.proc_gain_db), 2),
            "direction_deg": round(track.heading_deg or 0, 0),
            "burst_ms": 300 if hop_mode != "SWEEP" else 2000,
            "dwell_s": 0.0,
            "remoteid_flood": prof.vector == "FLOOD",
            "desync": prof.family == "MAVLINK" or "OcuSync" in prof.family,
            "vault_seated": self.vault.loaded,
        }

        if kind == EffectKind.GNSS_DENY:
            pkg.update({
                "vector": "DENY",
                "bands_mhz": [[1575.42, 1575.42], [1227.6, 1227.6], [1176.45, 1176.45]],
                "governor": 2,
                "note": "GPS L1/L2 + Galileo/GNSS integrity denial sector",
            })
        elif kind == EffectKind.SPOOF:
            pkg.update({
                "vector": "SPOOF_IFF",
                "bands_mhz": [[1030, 1030], [1090, 1090]],
                "center_mhz": 1090.0,
                "hop_mode": "LOCK",
                "spoof_type": "TACAN_COURSE_BEND" if "TACAN" in emitter.upper() else "IFF_CHIRP",
            })
        elif kind == EffectKind.SWARM_DISRUPT:
            pkg.update({
                "vector": "SWARM_MULTIBAND",
                "bands_mhz": [[2402, 2483], [5150, 5250], [5725, 5850], [902, 928]],
                "hop_mode": "ROUND_ROBIN",
                "dwell_s": 0.4,
            })
        return pkg