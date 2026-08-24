"""Detection rules.

Each detector consumes packets one at a time and may emit alerts. Detectors are
independent and stateful; the engine feeds every packet to every detector.
"""

from __future__ import annotations

from sumud.detection.base import Detector
from sumud.detection.brute_force import BruteForceDetector
from sumud.detection.distributed_scan import DistributedScanDetector
from sumud.detection.icmp_flood import IcmpFloodDetector
from sumud.detection.port_scan import PortScanDetector
from sumud.detection.syn_flood import SynFloodDetector

#: Default detector set, instantiated fresh by the engine.
DEFAULT_DETECTORS: tuple[type[Detector], ...] = (
    PortScanDetector,
    SynFloodDetector,
    BruteForceDetector,
    IcmpFloodDetector,
    DistributedScanDetector,
)

__all__ = [
    "DEFAULT_DETECTORS",
    "BruteForceDetector",
    "Detector",
    "DistributedScanDetector",
    "IcmpFloodDetector",
    "PortScanDetector",
    "SynFloodDetector",
]
