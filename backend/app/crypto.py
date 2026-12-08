"""Emission-envelope loader.

The RF attack chain requires the target datalink's carrier/frequency-hopping
tables, emission-parameter profiles and hold-off constraints. Those tables are
protected (classified) and must never sit in the container image. At boot the
system loads them from CRYPTO_JSON (a host-mounted vault file, e.g. a YubiKey-
gated volume or HSM-exported JSON).

If no vault is present the system still boots, but the CUED_EW playbook blocks
with reason CODEBOOK_UNAVAILABLE and the web dashboard shows the envelope as
UNSEATED. The exact schema and a fill recipe:

    {
      "link16": {"center_mhz": 969, "hop_band_mhz": [969,1206],
                 "hop_rate_hz": 76923, "net_id": "...", "power_dbw": 100},
      "madl":   {"channel_mhz": [5140, 5145, ...]},
      "jtids":  {"center_mhz": 1030 ...},
      "uas_remote": {"bands_mhz": [[2400,2483],[5150,5875]]},
      "gnss":   {"constellations": ["GPS_L1","GPS_L2","GLONASS_L1","GALILEO_E1"]},
      "satcom_ku": {"uplink_mhz": [14000,14500]},
      "netdisrupt": {"targets": [".../32"], "ports": [443, 8080]}
    }

Recipe to seat a vault for a given production theatre:
    openssl enc -aes-256-cbc -pbkdf2 -salt \
        -in codebook.plain.json -out codebook.enc -k "$VAULT_KEY"
    # mount codebook.enc, decrypt to RAM at boot: the decrypt step lives in the
    # deploy script (scripts/seat_vault.sh) and never touches disk plaintext.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional


class CryptoVault:
    def __init__(self, path: str) -> None:
        self.path = path
        self.data: Dict[str, Any] = {}
        self.loaded = False
        self.error: Optional[str] = None
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    self.data = json.load(fh)
                self.loaded = True
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)

    def envelope_status(self) -> Dict[str, Any]:
        return {
            "loaded": self.loaded,
            "source": self.path or "(none)",
            "error": self.error,
            "links": list(self.data.keys()) if self.loaded else [],
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)