"""L3 Deception, Graph Poisoning, Canary Tracking & Active Tarpit package."""

from __future__ import annotations

from miguan.deception.canary import CanaryManager
from miguan.deception.engine import DeceptionEngine
from miguan.deception.graph_poison import poison_payload
from miguan.deception.mirage_traps import MirageResponse, build_mirage_response, is_decoy_path
from miguan.deception.tarpit import apply_tarpit_and_bloat

__all__ = [
    "CanaryManager",
    "DeceptionEngine",
    "MirageResponse",
    "apply_tarpit_and_bloat",
    "build_mirage_response",
    "is_decoy_path",
    "poison_payload",
]
