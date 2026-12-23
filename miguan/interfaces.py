"""Locked module protocols for MIGUAN (Phase 0 Contract).

Workers implement these protocols in their exclusive packages so integration
in Phase 2 requires zero interface guesswork.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from miguan.models import (
    CanaryRecord,
    DeceptionPlan,
    DetectionDecision,
    RequestObservation,
    SOCEvent,
)


@runtime_checkable
class BypassControllerProtocol(Protocol):
    """Physical bypass switch controlling proxy pass-through state."""

    def is_bypassed(self) -> bool: ...

    def set_bypass(self, enabled: bool, reason: str = "manual") -> bool: ...

    def status_snapshot(self) -> dict[str, Any]: ...


@runtime_checkable
class DetectorProtocol(Protocol):
    """L2 Detection Engine contract (implemented by W2)."""

    def evaluate(self, obs: RequestObservation) -> DetectionDecision: ...

    def get_session_summaries(self) -> list[dict[str, Any]]: ...

    def get_stats(self) -> dict[str, Any]: ...


@runtime_checkable
class DeceptionProtocol(Protocol):
    """L3 Deception & Active Countermeasure contract (implemented by W3)."""

    def scan_for_canaries(
        self,
        headers: dict[str, str],
        query_string: str,
        body_bytes: bytes,
        session_id: str,
        path: str,
    ) -> tuple[str, ...]: ...

    def plan_response(
        self,
        obs: RequestObservation,
        decision: DetectionDecision,
        query_string: str = "",
        body_bytes: bytes = b"",
    ) -> DeceptionPlan: ...

    def poison_payload(
        self,
        path: str,
        content_type: str,
        original_body: bytes,
        session_id: str,
    ) -> bytes: ...

    def list_canaries(self) -> list[CanaryRecord]: ...

    def get_stats(self) -> dict[str, Any]: ...


@runtime_checkable
class SOCReporterProtocol(Protocol):
    """L4 Security SOC Telemetry contract (implemented by W4)."""

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    def emit(self, event: SOCEvent) -> bool: ...

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]: ...

    def get_health(self) -> dict[str, Any]: ...
