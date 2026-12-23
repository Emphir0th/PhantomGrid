"""Monotonic threat state for each active session."""

from collections import OrderedDict
from collections.abc import ValuesView
from dataclasses import dataclass, field

from miguan.models import DetectionDecision, MiguanConfig, RequestObservation, ThreatLevel

from .signals import S5_CANARY_REUSED


@dataclass
class _State:
    session_id: str
    source_ip: str
    last_seen_ms: int
    level: ThreatLevel = ThreatLevel.NORMAL
    max_score: int = 0
    last_score: int = 0
    triggered_signals: set[str] = field(default_factory=set)
    request_count: int = 0


class ThreatStateMachine:
    def __init__(self, config: MiguanConfig) -> None:
        self.max_sessions = config.max_active_sessions
        if self.max_sessions < 1:
            raise ValueError("max_active_sessions must be positive")
        self.session_ttl_ms = config.session_ttl_seconds * 1000
        self._confirmed = config.confirmed_threshold
        self._suspicious = config.suspicious_threshold
        self._sessions: OrderedDict[str, _State] = OrderedDict()

    def states(self) -> ValuesView[_State]:
        return self._sessions.values()

    def update(
        self, obs: RequestObservation, score: int, triggered_signals: tuple[str, ...],
        window_request_count: int,
    ) -> DetectionDecision:
        key = obs.session_id
        state = self._sessions.get(key)
        if state is None and len(self._sessions) >= self.max_sessions:
            self._sessions.popitem(last=False)
        if state is None or 0 < self.session_ttl_ms <= obs.timestamp_ms - state.last_seen_ms:
            state = _State(key, obs.source_ip, obs.timestamp_ms)
            self._sessions[key] = state
        self._sessions.move_to_end(key)

        if score >= self._confirmed or S5_CANARY_REUSED in triggered_signals:
            candidate = ThreatLevel.CONFIRMED_AGENT
        elif score >= self._suspicious:
            candidate = ThreatLevel.SUSPICIOUS
        else:
            candidate = ThreatLevel.NORMAL

        previous = state.level
        state.level = max(previous, candidate)
        state.max_score = max(state.max_score, score)
        state.last_score = score
        state.triggered_signals.update(triggered_signals)
        state.request_count += 1
        if obs.timestamp_ms >= state.last_seen_ms:
            state.last_seen_ms = obs.timestamp_ms
            state.source_ip = obs.source_ip
        return DetectionDecision(
            session_id=key, level=state.level, score=score,
            triggered_signals=triggered_signals, previous_level=previous,
            newly_escalated=state.level > previous, window_request_count=window_request_count,
        )
