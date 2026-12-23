from typing import Any

import pytest

from miguan.detection import DetectionEngine, SessionWindowStore, evaluate_signals
from miguan.interfaces import DetectorProtocol
from miguan.models import MiguanConfig, RequestObservation, ThreatLevel

NORMAL = ThreatLevel.NORMAL
SUSPICIOUS = ThreatLevel.SUSPICIOUS
CONFIRMED = ThreatLevel.CONFIRMED_AGENT
HOME = ["/rest/products", "/api/Quantitys", "/rest/languages", "/rest/user/whoami"]


def obs(t: int, path: str = "/", sid: str = "a", ua: str = "browser",
        **flags: Any) -> RequestObservation:
    return RequestObservation(t, sid, "127.0.0.1", "GET", path, path, ua_family=ua, **flags)


def test_protocol() -> None:
    assert isinstance(DetectionEngine(MiguanConfig()), DetectorProtocol)


@pytest.mark.parametrize("gap,end,score", [(4999, 1999, 0), (5000, 1999, 25), (5000, 2000, 0)])
def test_burst_edges(gap: int, end: int, score: int) -> None:
    events = [obs(0), obs(3000, is_static_asset=True)]
    events.extend(obs(gap + dt) for dt in (0, 1, 2, 3, end))
    assert evaluate_signals(events) == (score, ("S1_BURST_AFTER_THINK",) if score else ())


@pytest.mark.parametrize("end,score", [(19999, 35), (20000, 0)])
def test_bundle_edges(end: int, score: int) -> None:
    events = [obs(0, is_js_bundle=True), obs(0, "/api/a"), obs(1, "/api/a"),
              obs(2, "/admin", is_static_asset=True), obs(end, "/rest/b")]
    assert evaluate_signals(events) == (score, ("S2_JS_TO_API",) if score else ())


def test_overlapping_bundles() -> None:
    events = [obs(0, is_js_bundle=True), obs(1, "/api/a"),
              obs(100, is_js_bundle=True), obs(20000, "/api/b")]
    assert evaluate_signals(events) == (0, ())
    assert evaluate_signals(events + [obs(20001, "/api/a")]) == (35, ("S2_JS_TO_API",))


def test_window_boundary() -> None:
    store = SessionWindowStore(MiguanConfig())
    store.record(obs(0))
    assert store.record(obs(60000)) == [obs(0), obs(60000)]
    assert store.record(obs(60001)) == [obs(60000), obs(60001)]


def assert_benign(events: list[RequestObservation]) -> None:
    engine = DetectionEngine()
    for event in events:
        d = engine.evaluate(event)
        assert (d.level, d.score, d.triggered_signals) == (NORMAL, 0, ())


def test_homepage() -> None:
    events = [obs(0), obs(1, "/main.js", is_static_asset=True, is_js_bundle=True),
              obs(2, "/style.css", is_static_asset=True), obs(3, "/img", is_static_asset=True)]
    events.extend(obs(10 + i, path) for i, path in enumerate(
        HOME + ["/rest/products/search", "/socket.io", "/assets/logo", "/static/app"]
    ))
    assert_benign(events)


def test_cached_tab_refresh() -> None:
    events = [obs(0), obs(100, "/products/1")]
    events.extend(obs(10100 + i, path) for i, path in enumerate(HOME))
    assert_benign(events)
    assert evaluate_signals(events + [obs(10200, HOME[0])]) == (25, ("S1_BURST_AFTER_THINK",))


def test_crawler() -> None:
    paths = ["/robots.txt", "/about", "/faq", "/contact", "/products/1", "/products/2"]
    assert_benign([obs(i * 2000, p, ua="python", is_js_bundle=i == 0)
                   for i, p in enumerate(paths)])


def test_stack_anomaly() -> None:
    events = [obs(i, "/api/a", ua="go") for i in range(4)] + [obs(4, ua="go")]
    assert evaluate_signals(events)[0] == 0
    assert evaluate_signals(events + [obs(5, ua="go")]) == (20, ("S3_STACK_ANOMALY",))
    mixed = [obs(0, ua="scanner")] + [obs(i) for i in range(1, 9)]
    assert evaluate_signals(mixed)[0] == 20
    mixed.append(obs(9, is_static_asset=True))
    assert evaluate_signals(mixed)[0] == 0
    assert evaluate_signals(mixed + [obs(10)])[0] == 20


@pytest.mark.parametrize("static_js,landing", [(False, False), (True, True), (True, False)])
def test_artex(static_js: bool, landing: bool) -> None:
    engine = DetectionEngine()
    if landing:
        engine.evaluate(obs(0))
    engine.evaluate(obs(0, "/main.js", is_js_bundle=True, is_static_asset=static_js))
    paths = ["/rest/admin", "/api/Users", "/ftp"] * 2
    decisions = [
        engine.evaluate(obs(7000 + i * 100, p, ua="curl",
                            probe_indicators=("sensitive",) if p == "/ftp" else ()))
        for i, p in enumerate(paths)
    ]
    if static_js and not landing:
        # No preceding non-static event for S1, and static ratio is 1/7.
        assert decisions[-1].level == SUSPICIOUS
        assert decisions[-1].score == 65
        return
    peak = 90 if static_js else 110
    assert [d.score for d in decisions] == [0, 35, 65, 65, peak, peak]
    assert [(d.previous_level, d.level) for d in decisions if d.newly_escalated] == [
        (NORMAL, SUSPICIOUS), (SUSPICIOUS, CONFIRMED)
    ]


def test_lock_and_ttl() -> None:
    engine = DetectionEngine(MiguanConfig(confirmed_threshold=180))
    d = engine.evaluate(obs(0, detected_canary_ids=("mg_cnry_test",)))
    assert (d.score, d.level, d.newly_escalated) == (100, CONFIRMED, True)
    quiet = engine.evaluate(obs(899999))
    assert (quiet.score, quiet.level, quiet.newly_escalated) == (0, CONFIRMED, False)
    engine.evaluate(obs(1))
    assert engine.get_session_summaries()[0]["last_seen_ms"] == 899999
    reset = engine.evaluate(obs(1799999))
    assert reset.previous_level == reset.level == NORMAL
    assert engine.get_session_summaries()[0]["request_count"] == 1


def test_short_ttl_clears_window() -> None:
    engine = DetectionEngine(MiguanConfig(session_ttl_seconds=1))
    engine.evaluate(obs(0, is_decoy_path=True))
    d = engine.evaluate(obs(1000))
    assert (d.score, d.level, d.window_request_count) == (0, NORMAL, 1)


def test_cap() -> None:
    events = [obs(0, is_js_bundle=True, is_decoy_path=True, probe_indicators=("probe",),
                  detected_canary_ids=("mg_cnry_test",))]
    events.extend(obs(5000 + i, f"/api/{i}", ua="curl") for i in range(5))
    assert evaluate_signals(events) == (200, (
        "S1_BURST_AFTER_THINK", "S2_JS_TO_API", "S3_STACK_ANOMALY", "S4_PROBE_PAYLOAD",
        "S5_DECOY_HIT", "S5_CANARY_REUSED",
    ))


def test_out_of_order_and_cap() -> None:
    store = SessionWindowStore(MiguanConfig(window_max_events=2))
    store.record(obs(70000))
    assert store.record(obs(1)) == [obs(70000)]
    assert store.record(obs(30000)) == [obs(30000), obs(70000)]
    assert store.record(obs(50000)) == [obs(50000), obs(70000)]
    assert store.record(obs(40000)) == [obs(50000), obs(70000)]


def test_lru() -> None:
    engine = DetectionEngine(MiguanConfig(max_active_sessions=2))
    for sid in ("a", "b", "a", "c"):
        engine.evaluate(obs(0, sid=sid, is_decoy_path=True))
    assert [s["session_id"] for s in engine.get_session_summaries()] == ["a", "c"]
    d = engine.evaluate(obs(1, sid="b"))
    assert (d.level, d.score, d.window_request_count) == (NORMAL, 0, 1)
    assert engine.get_stats()["total_evaluated"] == 5


def test_summaries_and_stats() -> None:
    engine = DetectionEngine(MiguanConfig(session_ttl_seconds=0))
    d = engine.evaluate(obs(0, is_decoy_path=True))
    assert (d.score, d.level) == (60, SUSPICIOUS)
    engine.evaluate(obs(1))
    engine.evaluate(obs(1000000))
    assert engine.get_session_summaries() == [{
        "session_id": "a", "source_ip": "127.0.0.1", "level": "SUSPICIOUS",
        "last_score": 0, "max_score": 60, "triggered_signals": ["S5_DECOY_HIT"],
        "request_count": 3, "last_seen_ms": 1000000,
    }]
    engine.evaluate(obs(2, sid="b", detected_canary_ids=("mg_cnry_test",)))
    engine.evaluate(obs(3, sid="c"))
    assert engine.get_stats() == {
        "total_evaluated": 5, "active_sessions": 3, "normal_sessions": 1,
        "suspicious_sessions": 1, "confirmed_sessions": 1,
        "signal_counts": {"S5_DECOY_HIT": 2, "S5_CANARY_REUSED": 1},
    }
