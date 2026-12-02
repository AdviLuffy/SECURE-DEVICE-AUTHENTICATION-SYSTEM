"""Single source of truth for device hardware types and how they are labelled.

Every user-facing "simulated / hardware" label (is_simulated flags, notices, the
health summary, dashboard badges) is derived from a device's hardware_type via
this module, never hard-coded elsewhere.
"""

from enum import Enum
from typing import Dict, Optional


class HardwareType(str, Enum):
    SIMULATED = "SIMULATED"
    ZEDBOARD_PROTOTYPE = "ZEDBOARD_PROTOTYPE"


_PROFILES: Dict[str, Dict[str, object]] = {
    HardwareType.SIMULATED.value: {
        "label": "Simulated",
        "is_simulated": True,
        "description": "Server-side simulator signs with a demo Ed25519 key.",
        "notice": (
            "Simulated device: the server-side simulator signs with a demo Ed25519 key; "
            "the firmware measurement is the SHA-384 of a fixed demo string."
        ),
    },
    HardwareType.ZEDBOARD_PROTOTYPE.value: {
        "label": "ZedBoard Prototype",
        "is_simulated": False,
        "description": (
            "Real ZedBoard; Ed25519 key held in software; firmware hash from a "
            "Caliptra-derived SHA-384/512 accelerator in FPGA fabric."
        ),
        "notice": (
            "ZedBoard prototype: Ed25519 key held in software on the board; firmware "
            "measurement checked against server policy."
        ),
    },
}

# Conservative fallback for unrecognised values found in an existing database:
# never claim real hardware for something we cannot identify.
_UNKNOWN = {
    "label": "Simulated (unrecognised hardware type)",
    "is_simulated": True,
    "description": "Unrecognised hardware_type in the registry; treated as simulated.",
    "notice": "Unrecognised hardware type; treated as simulated.",
}


def profile(hardware_type: Optional[str]) -> Dict[str, object]:
    return _PROFILES.get(hardware_type or "", _UNKNOWN)


def is_simulated(hardware_type: Optional[str]) -> bool:
    return bool(profile(hardware_type)["is_simulated"])


def label(hardware_type: Optional[str]) -> str:
    return str(profile(hardware_type)["label"])


def description(hardware_type: Optional[str]) -> str:
    return str(profile(hardware_type)["description"])


def notice(hardware_type: Optional[str]) -> str:
    return str(profile(hardware_type)["notice"])


def summarize(hardware_types) -> Dict[str, int]:
    """Count registered devices per known type (unknown values count as SIMULATED)."""
    counts = {t.value: 0 for t in HardwareType}
    for t in hardware_types:
        key = t if t in _PROFILES else HardwareType.SIMULATED.value
        counts[key] += 1
    return counts


def hardware_status(counts: Dict[str, int]) -> str:
    return (
        f"{counts.get(HardwareType.SIMULATED.value, 0)} simulated, "
        f"{counts.get(HardwareType.ZEDBOARD_PROTOTYPE.value, 0)} ZedBoard prototype device(s) registered"
    )
