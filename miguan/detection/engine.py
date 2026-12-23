"""Session detection and lifetime evaluation counters."""

from collections import Counter
from typing import Any

from miguan.models import DetectionDecision, MiguanConfig, RequestObservation, ThreatLevel

from .signals import evaluate_signals
from .state_machine import ThreatStateMachine
from .windows import SessionWindowStore


class DetectionEngine:
    def __init__(self, config: MiguanConfig | None = None) -> None:
        config = config or MiguanConfig()
        self._windows = SessionWindowStore(config)
        self._machine = ThreatStateMachine(config)
        self._total = 0
        self._counts: Counter[str] = Counter()

    def evaluate(self, obs: RequestObservation) -> DetectionDecision:
        events = self._windows.record(obs)
        score, signals = evaluate_signals(events)
        decision = self._machine.update(obs, score, signals, len(events))
        self._total += 1
        self._counts.update(signals)
        return decision

    def get_session_summaries(self) -> list[dict[str, Any]]:
        """Include all signals seen during the current session lifetime."""
        return [
            {
                "session_id": s.session_id,
                "source_ip": s.source_ip,
                "level": s.level.value,
                "max_score": s.max_score,
                "last_score": s.last_score,
                "triggered_signals": sorted(s.triggered_signals),
                "request_count": s.request_count,
                "last_seen_ms": s.last_seen_ms,
            }
            for s in self._machine.states()
        ]

    def get_stats(self) -> dict[str, Any]:
        """Count each signal once per evaluation where it appears."""
        states = self._machine.states()
        levels = Counter(s.level for s in states)
        return {
            "total_evaluated": self._total,
            "active_sessions": len(states),
            "normal_sessions": levels[ThreatLevel.NORMAL],
            "suspicious_sessions": levels[ThreatLevel.SUSPICIOUS],
            "confirmed_sessions": levels[ThreatLevel.CONFIRMED_AGENT],
            "signal_counts": dict(self._counts),
        }
