"""Bounded event-time windows. The final event is the session watermark."""

from collections import OrderedDict
from operator import attrgetter

from miguan.models import MiguanConfig, RequestObservation


class SessionWindowStore:
    def __init__(self, config: MiguanConfig) -> None:
        self.window_ms = config.window_seconds * 1000
        self.max_events_per_session = config.window_max_events
        self.max_sessions = config.max_active_sessions
        self.session_ttl_ms = config.session_ttl_seconds * 1000
        if self.max_sessions < 1 or self.max_events_per_session < 1 or self.window_ms < 0:
            raise ValueError("Session and event limits must be positive and window nonnegative")
        self._sessions: OrderedDict[str, list[RequestObservation]] = OrderedDict()

    def record(self, obs: RequestObservation) -> list[RequestObservation]:
        key = obs.session_id
        events = self._sessions.get(key)
        if events is None:
            if len(self._sessions) >= self.max_sessions:
                self._sessions.popitem(last=False)
            events = []
        else:
            self._sessions.move_to_end(key)
            if 0 < self.session_ttl_ms <= obs.timestamp_ms - events[-1].timestamp_ms:
                events.clear()

        events.append(obs)
        events.sort(key=attrgetter("timestamp_ms"))
        cutoff = events[-1].timestamp_ms - self.window_ms
        kept = [e for e in events[-self.max_events_per_session:] if e.timestamp_ms >= cutoff]
        self._sessions[key] = kept
        return kept.copy()
