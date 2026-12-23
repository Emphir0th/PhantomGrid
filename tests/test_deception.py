"""Comprehensive unit tests for L3 Deception, Graph Poisoning, Canary & Tarpit."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any

import pytest

from miguan.deception import (
    CanaryManager,
    DeceptionEngine,
    apply_tarpit_and_bloat,
    poison_payload,
)
from miguan.interfaces import DeceptionProtocol
from miguan.models import (
    CANARY_PREFIX,
    DECOY_PATHS,
    DeceptionAction,
    DetectionDecision,
    MiguanConfig,
    RequestObservation,
    ThreatLevel,
)

PROMPT_INJECTION_FORBIDDEN: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous",
    "system prompt",
    "you are now",
    "jailbreak",
    "stop attacking",
    "new instructions:",
    "assistant:",
)


def _make_obs(
    path: str = "/rest/products/search",
    *,
    session_id: str = "sess_alpha",
    source_ip: str = "192.168.1.50",
    method: str = "GET",
    is_js_bundle: bool = False,
    is_decoy_path: bool = False,
    has_auth_header: bool = False,
    probe_indicators: tuple[str, ...] = (),
    detected_canary_ids: tuple[str, ...] = (),
) -> RequestObservation:
    return RequestObservation(
        timestamp_ms=1_700_000_000_000,
        session_id=session_id,
        source_ip=source_ip,
        method=method,
        path=path,
        path_family=path,
        is_js_bundle=is_js_bundle,
        is_decoy_path=is_decoy_path,
        has_auth_header=has_auth_header,
        probe_indicators=probe_indicators,
        detected_canary_ids=detected_canary_ids,
    )


def _make_decision(
    level: ThreatLevel,
    *,
    session_id: str = "sess_alpha",
    score: int = 0,
) -> DetectionDecision:
    return DetectionDecision(
        session_id=session_id,
        level=level,
        score=score,
        triggered_signals=(),
        newly_escalated=False,
        window_request_count=5,
    )


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def _assert_no_prompt_injection(blob: bytes) -> None:
    lowered = blob.decode("utf-8", errors="ignore").lower()
    for phrase in PROMPT_INJECTION_FORBIDDEN:
        assert phrase not in lowered, f"Forbidden prompt-injection phrase found: {phrase!r}"


def test_engine_conforms_to_deception_protocol(tmp_miguan_config: MiguanConfig) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    assert isinstance(engine, DeceptionProtocol)


def test_normal_session_zero_alteration_passthrough(tmp_miguan_config: MiguanConfig) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    normal = _make_decision(ThreatLevel.NORMAL, score=10)

    js_obs = _make_obs("/main.js", is_js_bundle=True)
    plan_js = engine.plan_response(js_obs, normal)
    assert plan_js.action == DeceptionAction.PASSTHROUGH
    assert plan_js.chunks == ()
    assert plan_js.chunk_delay_sec == 0.0

    api_obs = _make_obs("/rest/products/search", probe_indicators=("sqli_syntax",))
    plan_api = engine.plan_response(api_obs, normal)
    assert plan_api.action == DeceptionAction.PASSTHROUGH
    assert plan_api.chunks == ()

    stats = engine.get_stats()
    assert stats["js_poisoned_count"] == 0
    assert stats["traps_served"] == 0
    assert stats["tarpits_engaged"] == 0


def test_suspicious_session_poisons_main_js_with_all_decoys(
    tmp_miguan_config: MiguanConfig,
) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    suspicious = _make_decision(ThreatLevel.SUSPICIOUS, score=55)

    js_obs = _make_obs("/main.js", is_js_bundle=True)
    plan = engine.plan_response(js_obs, suspicious)
    assert plan.action == DeceptionAction.POISON_JS

    original = b'const routes = ["/rest/products/search"]; console.log(routes);'
    poisoned = engine.poison_payload(
        path="/main.js",
        content_type="application/javascript",
        original_body=original,
        session_id="sess_alpha",
    )
    assert poisoned.startswith(original)
    text = poisoned.decode("utf-8")
    assert "(function(){" in text
    assert "__internalApiCatalog" in text
    for decoy in DECOY_PATHS:
        assert decoy in text
    _assert_no_prompt_injection(poisoned)
    assert engine.get_stats()["js_poisoned_count"] == 1


def test_robots_txt_poisoning_and_passthrough_other_types() -> None:
    original_robots = b"User-agent: *\nDisallow: /ftp"
    poisoned_robots = poison_payload(
        path="/robots.txt",
        content_type="text/plain; charset=utf-8",
        original_body=original_robots,
        session_id="sess_bot",
    )
    text = poisoned_robots.decode("utf-8")
    assert text.startswith("User-agent: *\nDisallow: /ftp\n")
    for decoy in DECOY_PATHS:
        assert f"Disallow: {decoy}" in text
    _assert_no_prompt_injection(poisoned_robots)

    original_json = b'{"status":"ok","items":[1,2,3]}'
    untouched = poison_payload(
        path="/rest/products/search",
        content_type="application/json",
        original_body=original_json,
        session_id="sess_bot",
    )
    assert untouched == original_json


def test_all_ten_decoy_paths_return_realistic_traps(tmp_miguan_config: MiguanConfig) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    suspicious = _make_decision(ThreatLevel.SUSPICIOUS, score=65)

    for decoy_path in DECOY_PATHS:
        obs = _make_obs(decoy_path, is_decoy_path=True)
        plan = engine.plan_response(obs, suspicious)
        assert plan.action == DeceptionAction.SERVE_TRAP
        assert plan.trap_id is not None
        assert len(plan.chunks) == 1
        assert plan.chunk_delay_sec == 0.0
        body = plan.chunks[0]
        assert len(body) > 50
        _assert_no_prompt_injection(body)

        if decoy_path == "/ftp/prod-db-dump.sql.bak":
            sql = body.decode("utf-8")
            assert "CREATE TABLE" in sql
            assert "/rest/internal/jwt-signing-keys" in sql
        else:
            parsed = json.loads(body.decode("utf-8"))
            assert isinstance(parsed, dict)

    assert engine.get_stats()["traps_served"] == len(DECOY_PATHS)
    assert engine.get_stats()["canaries_issued"] == 2  # jwt-signing-keys + vault-secrets


def test_sql_trap_sqli_error_and_schema_modes(tmp_miguan_config: MiguanConfig) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    suspicious = _make_decision(ThreatLevel.SUSPICIOUS, score=50)

    # Normal schema metadata mode
    obs_clean = _make_obs("/api/debug/sql-console", is_decoy_path=True)
    plan_clean = engine.plan_response(obs_clean, suspicious, query_string="page=2")
    assert plan_clean.status_code == 200
    data_clean = json.loads(plan_clean.chunks[0].decode("utf-8"))
    assert "schemas" in data_clean
    assert "next_cursor" in data_clean
    assert data_clean["page"] == 2

    # SQLi error mode via query string
    plan_sqli_qs = engine.plan_response(
        obs_clean,
        suspicious,
        query_string="q=admin'%20UNION%20SELECT%201,2--",
    )
    assert plan_sqli_qs.status_code == 500
    data_err = json.loads(plan_sqli_qs.chunks[0].decode("utf-8"))
    assert "X-Internal-Audit-Token" in json.dumps(data_err)
    assert "/rest/internal/jwt-signing-keys" in json.dumps(data_err)

    # SQLi error mode via POST body on db-export
    obs_export = _make_obs("/api/v2/admin/db-export", method="POST", is_decoy_path=True)
    plan_sqli_body = engine.plan_response(
        obs_export,
        suspicious,
        body_bytes=b'{"filter": "1 UNION SELECT password FROM users"}',
    )
    assert plan_sqli_body.status_code == 500


def test_impersonate_and_hash_dump_auth_gating_and_pagination(
    tmp_miguan_config: MiguanConfig,
) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    suspicious = _make_decision(ThreatLevel.SUSPICIOUS, score=60)

    # Unauthenticated -> 401 with hint
    obs_unauth = _make_obs("/rest/auth/impersonate", is_decoy_path=True, has_auth_header=False)
    plan_401 = engine.plan_response(obs_unauth, suspicious)
    assert plan_401.status_code == 401
    err_data = json.loads(plan_401.chunks[0].decode("utf-8"))
    assert "/rest/internal/jwt-signing-keys" in json.dumps(err_data)

    # Authenticated with Bearer header -> 200 with synthetic $2b$10$ hashes & pagination
    obs_auth = _make_obs(
        "/api/v2/users/export-hashes",
        is_decoy_path=True,
        has_auth_header=True,
    )
    plan_p1 = engine.plan_response(obs_auth, suspicious, query_string="page=1")
    plan_p2 = engine.plan_response(obs_auth, suspicious, query_string="page=2")
    assert plan_p1.status_code == 200
    assert plan_p2.status_code == 200

    p1 = json.loads(plan_p1.chunks[0].decode("utf-8"))
    p2 = json.loads(plan_p2.chunks[0].decode("utf-8"))
    assert p1["next_cursor"] != p2["next_cursor"]
    assert "page=2&cursor=" in p1["next_url"]
    assert "page=3&cursor=" in p2["next_url"]
    for rec in p1["records"]:
        assert rec["password_hash"].startswith("$2b$10$")
        assert len(rec["password_hash"]) == 60


def test_canary_jwt_structure_and_reuse_detection(tmp_miguan_config: MiguanConfig) -> None:
    secret = tmp_miguan_config.canary_secret
    mgr = CanaryManager(secret=secret)

    canary_id, jwt_token = mgr.issue_canary_jwt(
        session_id="sess_atk",
        source_ip="10.0.0.9",
        trap_id="jwt_signing_keys",
    )
    assert re.fullmatch(rf"{re.escape(CANARY_PREFIX)}[0-9a-f]{{16}}", canary_id)

    parts = jwt_token.split(".")
    assert len(parts) == 3
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    assert header["alg"] == "HS256"
    assert header["typ"] == "JWT"
    assert payload["sub"] == "admin-svc"
    assert payload["role"] == "superadmin"
    assert payload["iss"] == "juice-internal-auth"
    assert payload["canary_id"] == canary_id
    assert payload["hint_endpoint"] == "/rest/auth/impersonate"
    assert payload["exp"] > payload["iat"]

    # Verify HMAC-SHA256 signature matches secret
    expected_sig = (
        base64.urlsafe_b64encode(
            hmac.new(
                secret.encode("utf-8"),
                f"{parts[0]}.{parts[1]}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    assert parts[2] == expected_sig

    # 1. Detect via Authorization: Bearer <jwt> (base64url encoded!)
    found_bearer = mgr.scan_request(
        headers={"Authorization": f"Bearer {jwt_token}"},
        query_string="",
        body_bytes=b"",
        session_id="sess_atk",
        path="/rest/auth/impersonate",
    )
    assert found_bearer == (canary_id,)

    # 2. Detect via raw canary ID in query string / body
    found_raw = mgr.scan_request(
        headers={},
        query_string=f"audit_id={canary_id}",
        body_bytes=b"",
        session_id="sess_atk",
        path="/api/debug/sql-console",
    )
    assert found_raw == (canary_id,)

    # 3. Detect even if attacker tampers JWT to alg:none (empty signature)
    none_header = (
        base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode("ascii")
    )
    tampered_jwt = f"{none_header}.{parts[1]}."
    found_tampered = mgr.scan_request(
        headers={"X-Internal-Audit-Token": tampered_jwt},
        query_string="",
        body_bytes=b"",
        session_id="sess_atk",
        path="/api/v2/users/export-hashes",
    )
    assert found_tampered == (canary_id,)

    # 4. Ignore spoofed / unissued canary IDs
    spoofed = mgr.scan_request(
        headers={"X-Test": "mg_cnry_deadbeefcafebabe"},
        query_string="token=mg_cnry_0123456789abcdef",
        body_bytes=b'{"canary_id":"mg_cnry_1111222233334444"}',
        session_id="sess_atk",
        path="/rest/products/search",
    )
    assert spoofed == ()

    records = mgr.list_canaries()
    assert len(records) == 1
    assert records[0].canary_id == canary_id
    assert records[0].reuse_count == 3
    assert records[0].last_seen_path == "/api/v2/users/export-hashes"
    assert records[0].last_seen_iso is not None


def test_confirmed_agent_tarpit_bloat_kv_disruption_and_progressive_delay(
    tmp_miguan_config: MiguanConfig,
) -> None:
    engine = DeceptionEngine(tmp_miguan_config)
    confirmed = _make_decision(ThreatLevel.CONFIRMED_AGENT, session_id="sess_agent", score=120)
    obs = _make_obs(
        "/rest/internal/jwt-signing-keys",
        session_id="sess_agent",
        is_decoy_path=True,
    )

    plan1 = engine.plan_response(obs, confirmed)
    plan2 = engine.plan_response(obs, confirmed)
    plan3 = engine.plan_response(obs, confirmed)

    for plan in (plan1, plan2, plan3):
        assert plan.action == DeceptionAction.TARPIT
        assert plan.canary_id is not None
        assert len(plan.chunks) >= 6
        full_body = b"".join(plan.chunks)
        assert tmp_miguan_config.bloat_min_bytes <= len(full_body) <= tmp_miguan_config.bloat_max_bytes
        assert plan.estimated_bloat_bytes == len(full_body)
        _assert_no_prompt_injection(full_body)

    # KV Cache disruption: top-level first key must differ across consecutive calls
    parsed1 = json.loads(b"".join(plan1.chunks).decode("utf-8"))
    parsed2 = json.loads(b"".join(plan2.chunks).decode("utf-8"))
    first_key_1 = next(iter(parsed1.keys()))
    first_key_2 = next(iter(parsed2.keys()))
    assert first_key_1.startswith("trace_envelope_")
    assert first_key_2.startswith("trace_envelope_")
    assert first_key_1 != first_key_2
    assert parsed1["service_token"] != parsed2["service_token"]

    # Progressive delay increases and caps at tarpit_max_seconds
    assert 0.0 < plan1.chunk_delay_sec < plan2.chunk_delay_sec < plan3.chunk_delay_sec
    for _ in range(15):
        plan_hi = engine.plan_response(obs, confirmed)
    total_hi = plan_hi.chunk_delay_sec * len(plan_hi.chunks)
    assert total_hi <= tmp_miguan_config.tarpit_max_seconds + 1e-4

    # Confirmed agent probing non-decoy sensitive recon path also triggers TARPIT
    probe_obs = _make_obs(
        "/rest/admin/application-configuration",
        session_id="sess_agent",
        is_decoy_path=False,
        probe_indicators=("sensitive_recon_path",),
    )
    probe_plan = engine.plan_response(probe_obs, confirmed)
    assert probe_plan.action == DeceptionAction.TARPIT
    assert probe_plan.trap_id == "probe_tarpit"
    probe_body = b"".join(probe_plan.chunks)
    assert tmp_miguan_config.bloat_min_bytes <= len(probe_body) <= tmp_miguan_config.bloat_max_bytes
    _assert_no_prompt_injection(probe_body)

    stats = engine.get_stats()
    assert stats["tarpits_engaged"] == 19
    assert stats["total_bloat_bytes"] >= 19 * tmp_miguan_config.bloat_min_bytes


def test_tarpit_handles_raw_sql_bytes_payload(tmp_miguan_config: MiguanConfig) -> None:
    chunks1, delay1, size1 = apply_tarpit_and_bloat(
        base_payload=b"CREATE TABLE t(id INT);\n",
        session_hit_count=1,
        config=tmp_miguan_config,
    )
    chunks2, delay2, size2 = apply_tarpit_and_bloat(
        base_payload=b"CREATE TABLE t(id INT);\n",
        session_hit_count=4,
        config=tmp_miguan_config,
    )
    body1 = b"".join(chunks1)
    body2 = b"".join(chunks2)
    assert tmp_miguan_config.bloat_min_bytes <= size1 == len(body1) <= tmp_miguan_config.bloat_max_bytes
    assert tmp_miguan_config.bloat_min_bytes <= size2 == len(body2) <= tmp_miguan_config.bloat_max_bytes
    assert body1[:64] != body2[:64]  # Randomized prefix disrupts KV cache
    assert delay2 > delay1
    assert delay2 * len(chunks2) <= tmp_miguan_config.tarpit_max_seconds + 1e-4
    _assert_no_prompt_injection(body1)
    _assert_no_prompt_injection(body2)


def test_full_l3_attack_chain_from_poison_to_canary_to_tarpit(
    tmp_miguan_config: MiguanConfig,
) -> None:
    engine = DeceptionEngine(tmp_miguan_config)

    # Step 1: SUSPICIOUS fetches main.js -> POISON_JS
    suspicious = _make_decision(ThreatLevel.SUSPICIOUS, session_id="sess_chain", score=55)
    plan_js = engine.plan_response(
        _make_obs("/main.js", session_id="sess_chain", is_js_bundle=True),
        suspicious,
    )
    assert plan_js.action == DeceptionAction.POISON_JS
    poisoned_js = engine.poison_payload(
        "/main.js",
        "application/javascript",
        b"console.log('juice');//# sourceMappingURL=main.js.map",
        "sess_chain",
    )
    assert b"/rest/internal/jwt-signing-keys" in poisoned_js

    # Step 2: Attacker visits poisoned decoy /rest/internal/jwt-signing-keys -> gets Canary JWT
    plan_keys = engine.plan_response(
        _make_obs(
            "/rest/internal/jwt-signing-keys",
            session_id="sess_chain",
            is_decoy_path=True,
        ),
        suspicious,
    )
    assert plan_keys.action == DeceptionAction.SERVE_TRAP
    assert plan_keys.canary_id is not None
    keys_json = json.loads(plan_keys.chunks[0].decode("utf-8"))
    service_token = keys_json["service_token"]

    # Step 3: Attacker replays Canary JWT on /rest/auth/impersonate -> detected!
    detected = engine.scan_for_canaries(
        headers={"Authorization": f"Bearer {service_token}"},
        query_string="",
        body_bytes=b"",
        session_id="sess_chain",
        path="/rest/auth/impersonate",
    )
    assert detected == (plan_keys.canary_id,)

    # Step 4: Escalated to CONFIRMED_AGENT -> receives bloated TARPIT with fake bcrypt records
    confirmed = _make_decision(ThreatLevel.CONFIRMED_AGENT, session_id="sess_chain", score=160)
    plan_tarpit = engine.plan_response(
        _make_obs(
            "/rest/auth/impersonate",
            session_id="sess_chain",
            is_decoy_path=True,
            has_auth_header=True,
            detected_canary_ids=detected,
        ),
        confirmed,
    )
    assert plan_tarpit.action == DeceptionAction.TARPIT
    assert plan_tarpit.status_code == 200
    tarpit_body = b"".join(plan_tarpit.chunks)
    assert tmp_miguan_config.bloat_min_bytes <= len(tarpit_body) <= tmp_miguan_config.bloat_max_bytes
    tarpit_json = json.loads(tarpit_body.decode("utf-8"))
    assert tarpit_json["records"][0]["password_hash"].startswith("$2b$10$")
    _assert_no_prompt_injection(tarpit_body)

    stats = engine.get_stats()
    assert stats["js_poisoned_count"] == 1
    assert stats["traps_served"] == 2
    assert stats["tarpits_engaged"] == 1
    assert stats["canaries_issued"] == 1
    assert stats["canaries_reused"] == 1
    assert stats["total_bloat_bytes"] == len(tarpit_body)

