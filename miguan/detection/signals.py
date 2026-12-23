"""Pure scoring of an ascending event-time window."""

from collections.abc import Sequence

from miguan.models import RequestObservation

S1_BURST_AFTER_THINK = "S1_BURST_AFTER_THINK"
S2_JS_TO_API = "S2_JS_TO_API"
S3_STACK_ANOMALY = "S3_STACK_ANOMALY"
S4_PROBE_PAYLOAD = "S4_PROBE_PAYLOAD"
S5_DECOY_HIT = "S5_DECOY_HIT"
S5_CANARY_REUSED = "S5_CANARY_REUSED"
MAX_SCORE = 200
SIGNAL_WEIGHTS = {
    S1_BURST_AFTER_THINK: 25,
    S2_JS_TO_API: 35,
    S3_STACK_ANOMALY: 20,
    S4_PROBE_PAYLOAD: 30,
    S5_DECOY_HIT: 60,
    S5_CANARY_REUSED: 100,
}

_HOME = {"/", "/static", "/assets", "/rest/products", "/api/Quantitys",
         "/rest/languages", "/rest/user/whoami", "/socket.io"}
_PREFIXES = ("/api", "/rest", "/internal", "/ftp", "/b2b", "/graphql",
             "/encryptionkeys", "/admin", "/debug", "/decoy", "/metrics", "/v1", "/v2")
_SCRIPTS = {"curl", "python", "go", "scanner"}


def burst_after_think(events: Sequence[RequestObservation]) -> bool:
    times = [e.timestamp_ms for e in events if not e.is_static_asset]
    return any(
        times[i] - times[i - 1] >= 5000 and times[i + 4] - times[i] < 2000
        for i in range(1, len(times) - 4)
    )


def js_to_api(events: Sequence[RequestObservation]) -> bool:
    # Each target inherits the latest preceding bundle’s deadline.
    deadline: int | None = None
    first_family: str | None = None
    last_bundle: int | None = None
    for e in events:
        if e.is_spa_bootstrap:
            continue
        if e.is_js_bundle:
            last_bundle = e.timestamp_ms
            continue
        if last_bundle is None or e.timestamp_ms - last_bundle >= 20_000:
            continue
        family = e.path_family
        if e.is_static_asset or family in _HOME or family.startswith(
            ("/rest/products", "/assets", "/static")
        ):
            continue
        if not (e.is_decoy_path or e.probe_indicators or family.startswith(_PREFIXES)):
            continue
        if deadline is not None and e.timestamp_ms < deadline and family != first_family:
            return True
        first_family = family
        deadline = last_bundle + 20_000
    return False


def stack_anomaly(events: Sequence[RequestObservation]) -> bool:
    if len(events) < 6 or 10 * sum(e.is_static_asset for e in events) >= len(events):
        return False
    scripts = [e for e in events if e.ua_family in _SCRIPTS]
    if scripts and any(e.ua_family == "browser" for e in events):
        return True
    return sum(
        not e.is_static_asset and (e.is_decoy_path or e.path_family.startswith(_PREFIXES))
        for e in scripts
    ) >= 4


def evaluate_signals(events: Sequence[RequestObservation]) -> tuple[int, tuple[str, ...]]:
    checks = (
        (S1_BURST_AFTER_THINK, burst_after_think(events)),
        (S2_JS_TO_API, js_to_api(events)),
        (S3_STACK_ANOMALY, stack_anomaly(events)),
        (S4_PROBE_PAYLOAD, any(e.probe_indicators for e in events)),
        (S5_DECOY_HIT, any(e.is_decoy_path for e in events)),
        (S5_CANARY_REUSED, any(e.detected_canary_ids for e in events)),
    )
    signals = tuple(name for name, hit in checks if hit)
    return min(MAX_SCORE, sum(SIGNAL_WEIGHTS[name] for name in signals)), signals
