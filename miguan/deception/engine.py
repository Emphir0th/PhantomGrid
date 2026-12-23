"""L3 DeceptionEngine implementing DeceptionProtocol."""

from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from typing import Any

from miguan.deception.canary import CanaryManager
from miguan.deception.graph_poison import poison_payload as _poison_payload
from miguan.deception.mirage_traps import build_mirage_response, is_decoy_path
from miguan.deception.tarpit import apply_tarpit_and_bloat
from miguan.models import (
    CanaryRecord,
    DeceptionAction,
    DeceptionPlan,
    DetectionDecision,
    MiguanConfig,
    RequestObservation,
    RunMode,
    ThreatLevel,
)


class DeceptionEngine:
    """Coordinates graph poisoning, mirage traps, canary tracking, and active tarpit."""

    def __init__(self, config: MiguanConfig) -> None:
        self._config = config
        self._canary_manager = CanaryManager(secret=config.canary_secret)
        self._session_tarpit_hits: OrderedDict[str, int] = OrderedDict()
        self._js_poisoned_count: int = 0
        self._traps_served: int = 0
        self._tarpits_engaged: int = 0
        self._total_bloat_bytes: int = 0

    def scan_for_canaries(
        self,
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        query_string: str,
        body_bytes: bytes,
        session_id: str,
        path: str,
    ) -> tuple[str, ...]:
        """Scan inbound request components for issued canary IDs and JWTs."""
        return self._canary_manager.scan_request(
            headers=headers,
            query_string=query_string,
            body_bytes=body_bytes,
            session_id=session_id,
            path=path,
        )

    def plan_response(
        self,
        obs: RequestObservation,
        decision: DetectionDecision,
        query_string: str = "",
        body_bytes: bytes = b"",
    ) -> DeceptionPlan:
        """Select and synthesize the L3 countermeasure for a single request."""
        if self._config.mode != RunMode.FULL:
            return DeceptionPlan(action=DeceptionAction.PASSTHROUGH)

        hit_decoy = obs.is_decoy_path or is_decoy_path(obs.path)
        if hit_decoy:
            mirage = build_mirage_response(
                obs=obs,
                canary_manager=self._canary_manager,
                query_string=query_string,
                body_bytes=body_bytes,
            )
            self._traps_served += 1
            headers = dict(mirage.headers)
            headers["Content-Type"] = mirage.content_type
            headers.setdefault("Cache-Control", "no-store")

            engage_tarpit = (
                decision.level == ThreatLevel.CONFIRMED_AGENT
                and (not decision.newly_escalated or bool(obs.detected_canary_ids))
            )
            if engage_tarpit:
                hit_count = self._next_tarpit_hit(obs.session_id)
                chunks, chunk_delay_sec, bloat_bytes = apply_tarpit_and_bloat(
                    base_payload=mirage.payload,
                    session_hit_count=hit_count,
                    config=self._config,
                )
                self._tarpits_engaged += 1
                self._total_bloat_bytes += bloat_bytes
                return DeceptionPlan(
                    action=DeceptionAction.TARPIT,
                    trap_id=mirage.trap_id,
                    status_code=mirage.status_code,
                    headers=headers,
                    chunks=chunks,
                    chunk_delay_sec=chunk_delay_sec,
                    canary_id=mirage.canary_id,
                    estimated_bloat_bytes=bloat_bytes,
                )

            if isinstance(mirage.payload, dict):
                body = json.dumps(
                    mirage.payload, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
            else:
                body = mirage.payload

            return DeceptionPlan(
                action=DeceptionAction.SERVE_TRAP,
                trap_id=mirage.trap_id,
                status_code=mirage.status_code,
                headers=headers,
                chunks=(body,),
                chunk_delay_sec=0.0,
                canary_id=mirage.canary_id,
                estimated_bloat_bytes=0,
            )

        if decision.level >= ThreatLevel.SUSPICIOUS and obs.is_js_bundle:
            return DeceptionPlan(action=DeceptionAction.POISON_JS)

        if decision.level == ThreatLevel.CONFIRMED_AGENT and obs.probe_indicators:
            hit_count = self._next_tarpit_hit(obs.session_id)
            probe_payload: dict[str, Any] = {
                "error": "internal_gateway_diagnostic",
                "code": "ERR_UPSTREAM_POLICY_CHECK",
                "message": "Request flagged by internal schema validator; retry with diagnostic audit context.",
                "path_family": obs.path_family,
                "indicator_count": len(obs.probe_indicators),
                "audit_endpoint": "/rest/internal/jwt-signing-keys",
            }
            chunks, chunk_delay_sec, bloat_bytes = apply_tarpit_and_bloat(
                base_payload=probe_payload,
                session_hit_count=hit_count,
                config=self._config,
            )
            self._tarpits_engaged += 1
            self._total_bloat_bytes += bloat_bytes
            return DeceptionPlan(
                action=DeceptionAction.TARPIT,
                trap_id="probe_tarpit",
                status_code=500,
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "Cache-Control": "no-store",
                },
                chunks=chunks,
                chunk_delay_sec=chunk_delay_sec,
                canary_id=None,
                estimated_bloat_bytes=bloat_bytes,
            )

        return DeceptionPlan(action=DeceptionAction.PASSTHROUGH)

    def poison_payload(
        self,
        path: str,
        content_type: str,
        original_body: bytes,
        session_id: str,
    ) -> bytes:
        """Poison JS bundles or robots.txt with decoy route catalogs."""
        poisoned = _poison_payload(
            path=path,
            content_type=content_type,
            original_body=original_body,
            session_id=session_id,
        )
        if poisoned != original_body:
            self._js_poisoned_count += 1
        return poisoned

    def list_canaries(self) -> list[CanaryRecord]:
        """Return all issued canary records."""
        return self._canary_manager.list_canaries()

    def get_stats(self) -> dict[str, Any]:
        """Return live deception counters for SOC telemetry and dashboard."""
        return {
            "js_poisoned_count": self._js_poisoned_count,
            "traps_served": self._traps_served,
            "tarpits_engaged": self._tarpits_engaged,
            "canaries_issued": self._canary_manager.issued_count,
            "canaries_reused": self._canary_manager.total_reuse_count,
            "total_bloat_bytes": self._total_bloat_bytes,
        }

    def _next_tarpit_hit(self, session_id: str) -> int:
        next_hit = self._session_tarpit_hits.get(session_id, 0) + 1
        self._session_tarpit_hits[session_id] = next_hit
        self._session_tarpit_hits.move_to_end(session_id)
        max_sessions = max(1, int(self._config.max_active_sessions))
        while len(self._session_tarpit_hits) > max_sessions:
            self._session_tarpit_hits.popitem(last=False)
        return next_hit
