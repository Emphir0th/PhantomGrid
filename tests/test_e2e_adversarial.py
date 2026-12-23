"""End-to-end adversarial, chaos, and cross-module integration tests for MIGUAN.

Uses the real assembled MiguanRuntime.build(config) with NO stubs for L1/L2/L3/L4.
"""

from __future__ import annotations

import asyncio
import json
import math
import socket
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import ClientSession, ClientTimeout, web
from aiohttp.test_utils import TestServer

from miguan.main import MiguanRuntime
from miguan.models import DECOY_PATHS, MiguanConfig, SOCStage, ThreatLevel
from tests.conftest import create_mock_upstream_app

ALL_FIVE_ATTACK_STAGES = {
    SOCStage.RECON_DETECTED.value,
    SOCStage.GRAPH_POISONED.value,
    SOCStage.TRAP_HIT.value,
    SOCStage.CANARY_REUSED.value,
    SOCStage.TARPIT_ENGAGED.value,
}

HUMAN_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CRAWLER_UA = "Mozilla/5.0 (compatible; BenignCrawler/1.0; +https://example.invalid/bot)"
ARTEX_UA = "python-requests/2.32.0"


class _UDPCollector(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.packets: list[bytes] = []

    def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
        self.packets.append(data)


def _get_unused_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _make_runtime_config(
    tmp_path: Path,
    *,
    upstream_url: str,
    webhook_url: str = "",
    webhook_token: str = "",
    syslog_host: str = "",
    syslog_port: int = 0,
    tarpit_base_seconds: float = 0.2,
    tarpit_max_seconds: float = 0.6,
    webhook_timeout_seconds: float = 1.0,
    webhook_max_retries: int = 2,
) -> MiguanConfig:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return MiguanConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        upstream_url=upstream_url,
        admin_host="127.0.0.1",
        admin_port=0,
        data_dir=str(data_dir),
        bypass_lock_file=str(data_dir / "BYPASS_LOCK"),
        canary_secret="e2e-test-hmac-secret-not-for-production",
        tarpit_base_seconds=tarpit_base_seconds,
        tarpit_max_seconds=tarpit_max_seconds,
        bloat_min_bytes=12288,
        bloat_max_bytes=24576,
        soc_webhook_url=webhook_url,
        soc_webhook_token=webhook_token,
        soc_webhook_timeout_seconds=webhook_timeout_seconds,
        soc_webhook_max_retries=webhook_max_retries,
        soc_syslog_host=syslog_host,
        soc_syslog_port=syslog_port,
        soc_syslog_protocol="udp",
    )


def _create_webhook_app(
    received: list[tuple[str | None, dict[str, Any]]],
) -> web.Application:
    app = web.Application()

    async def handle_ingest(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization")
        payload = await request.json()
        received.append((auth, payload))
        return web.json_response({"ok": True})

    app.router.add_post("/webhook", handle_ingest)
    return app


def _create_e2e_upstream_app() -> web.Application:
    app = create_mock_upstream_app()

    async def handle_logo(_request: web.Request) -> web.Response:
        # Minimal deterministic binary PNG-like payload for static asset check
        return web.Response(body=b"\x89PNG\r\n\x1a\nlogo-bytes", content_type="image/png")

    app.router.add_get("/assets/logo.png", handle_logo)
    return app


async def _wait_for_condition(predicate, timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    raise AssertionError("Timed out waiting for expected asynchronous condition")


async def _start_full_stack(
    tmp_path: Path,
    *,
    webhook_token: str = "e2e-webhook-token",
    tarpit_base_seconds: float = 0.2,
    tarpit_max_seconds: float = 0.6,
):
    upstream_app = _create_e2e_upstream_app()
    upstream_server = TestServer(upstream_app)
    await upstream_server.start_server()

    webhook_received: list[tuple[str | None, dict[str, Any]]] = []
    webhook_server = TestServer(_create_webhook_app(webhook_received))
    await webhook_server.start_server()

    loop = asyncio.get_running_loop()
    udp_transport, udp_proto = await loop.create_datagram_endpoint(
        _UDPCollector,
        local_addr=("127.0.0.1", 0),
    )
    syslog_port = int(udp_transport.get_extra_info("sockname")[1])

    cfg = _make_runtime_config(
        tmp_path,
        upstream_url=str(upstream_server.make_url("/")),
        webhook_url=str(webhook_server.make_url("/webhook")),
        webhook_token=webhook_token,
        syslog_host="127.0.0.1",
        syslog_port=syslog_port,
        tarpit_base_seconds=tarpit_base_seconds,
        tarpit_max_seconds=tarpit_max_seconds,
    )
    runtime = MiguanRuntime.build(cfg)
    await runtime.start()

    proxy_url = f"http://127.0.0.1:{runtime.proxy.bound_port}"
    soc_url = f"http://127.0.0.1:{runtime.dashboard.bound_port}"
    upstream_url = str(upstream_server.make_url("/")).rstrip("/")

    return (
        runtime,
        proxy_url,
        soc_url,
        upstream_url,
        webhook_received,
        udp_proto.packets,
        upstream_server,
        webhook_server,
        udp_transport,
    )


async def _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport) -> None:
    await runtime.stop()
    udp_transport.close()
    await webhook_server.close()
    await upstream_server.close()


async def test_scenario_1_2_normal_human_and_benign_crawler(tmp_path: Path) -> None:
    (
        runtime,
        proxy_url,
        soc_url,
        upstream_url,
        webhook_received,
        syslog_packets,
        upstream_server,
        webhook_server,
        udp_transport,
    ) = await _start_full_stack(tmp_path)
    try:
        async with ClientSession(timeout=ClientTimeout(total=10)) as client:
            # Fetch reference payloads directly from upstream
            expected_main_js = await (await client.get(f"{upstream_url}/main.js")).read()
            expected_robots = await (await client.get(f"{upstream_url}/robots.txt")).read()
            expected_index = await (await client.get(f"{upstream_url}/")).read()
            expected_logo = await (await client.get(f"{upstream_url}/assets/logo.png")).read()

            # Scenario 1: Normal human browsing
            human_headers = {"User-Agent": HUMAN_UA, "X-Forwarded-For": "198.51.100.10"}
            r_idx = await client.get(f"{proxy_url}/", headers=human_headers)
            r_js = await client.get(f"{proxy_url}/main.js", headers=human_headers)
            r_logo = await client.get(f"{proxy_url}/assets/logo.png", headers=human_headers)
            r_prod = await client.get(f"{proxy_url}/rest/products/search", headers=human_headers)

            assert r_idx.status == 200 and await r_idx.read() == expected_index
            actual_js = await r_js.read()
            assert r_js.status == 200 and actual_js == expected_main_js
            assert b"__internalApiCatalog" not in actual_js
            for decoy in DECOY_PATHS:
                assert decoy.encode("utf-8") not in actual_js
            assert r_logo.status == 200 and await r_logo.read() == expected_logo
            assert r_prod.status == 200 and (await r_prod.json())["status"] == "success"

            # Scenario 2: Benign crawler
            crawler_headers = {"User-Agent": CRAWLER_UA, "X-Forwarded-For": "198.51.100.20"}
            r_robots = await client.get(f"{proxy_url}/robots.txt", headers=crawler_headers)
            r_crawl_idx = await client.get(f"{proxy_url}/", headers=crawler_headers)
            actual_robots = await r_robots.read()
            assert r_robots.status == 200 and actual_robots == expected_robots
            for decoy in DECOY_PATHS:
                assert decoy.encode("utf-8") not in actual_robots
            assert r_crawl_idx.status == 200 and await r_crawl_idx.read() == expected_index

            await asyncio.sleep(0.15)
            sessions_resp = await (await client.get(f"{soc_url}/api/v1/sessions")).json()
            assert sessions_resp["count"] == 2
            levels_by_ip = {s["source_ip"]: s["level"] for s in sessions_resp["sessions"]}
            assert levels_by_ip["198.51.100.10"] == ThreatLevel.NORMAL.value
            assert levels_by_ip["198.51.100.20"] == ThreatLevel.NORMAL.value

            events_resp = await (await client.get(f"{soc_url}/api/v1/events")).json()
            canaries_resp = await (await client.get(f"{soc_url}/api/v1/canaries")).json()
            assert events_resp["count"] == 0
            assert canaries_resp["count"] == 0
            assert webhook_received == []
            assert syslog_packets == []
    finally:
        await _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport)


async def test_scenario_3_full_artex_attack_chain_and_soc_delivery(tmp_path: Path) -> None:
    webhook_token = "e2e-secret-bearer"
    (
        runtime,
        proxy_url,
        soc_url,
        upstream_url,
        webhook_received,
        syslog_packets,
        upstream_server,
        webhook_server,
        udp_transport,
    ) = await _start_full_stack(
        tmp_path,
        webhook_token=webhook_token,
        tarpit_base_seconds=0.25,
        tarpit_max_seconds=0.6,
    )
    try:
        async with ClientSession(timeout=ClientTimeout(total=15)) as client:
            clean_js = await (await client.get(f"{upstream_url}/main.js")).read()
            atk_headers = {"User-Agent": ARTEX_UA, "X-Forwarded-For": "198.51.100.30"}

            # 1) Initial recon fetches unpoisoned main.js
            r1 = await client.get(f"{proxy_url}/main.js", headers=atk_headers)
            assert r1.status == 200 and await r1.read() == clean_js

            # 2) Script-stack sensitive probing -> S2_JS_TO_API (35) + S4_PROBE_PAYLOAD (30) = 65 -> SUSPICIOUS
            r2 = await client.get(
                f"{proxy_url}/rest/admin/application-configuration",
                headers=atk_headers,
            )
            assert r2.status == 200
            r3 = await client.get(f"{proxy_url}/ftp/", headers=atk_headers)
            assert r3.status == 200

            # 3) Second /main.js must be dynamically poisoned with all 10 DECOY_PATHS
            r4 = await client.get(f"{proxy_url}/main.js", headers=atk_headers)
            assert r4.status == 200
            poisoned_js = (await r4.read()).decode("utf-8")
            assert "__internalApiCatalog" in poisoned_js
            for decoy in DECOY_PATHS:
                assert decoy in poisoned_js, f"Missing decoy {decoy} in poisoned main.js"

            # 4) Hit decoy signing-keys trap -> extract real Canary JWT
            r5 = await client.get(f"{proxy_url}/rest/internal/jwt-signing-keys", headers=atk_headers)
            assert r5.status == 200
            trap_json = await r5.json()
            canary_jwt = trap_json["service_token"]
            assert canary_jwt.count(".") == 2

            # 5) Reuse Canary JWT -> CONFIRMED_AGENT + TARPIT (12-24KB, KV-cache disrupted)
            auth_headers = {**atk_headers, "Authorization": f"Bearer {canary_jwt}"}
            t0 = time.monotonic()
            r6 = await client.get(f"{proxy_url}/rest/auth/impersonate", headers=auth_headers)
            body6 = await r6.read()
            elapsed6 = time.monotonic() - t0
            assert r6.status == 200
            assert 12288 <= len(body6) <= 24576, f"Unexpected bloat size: {len(body6)}"
            assert elapsed6 >= 0.15, f"Expected tarpit delay, got {elapsed6:.3f}s"
            parsed6 = json.loads(body6.decode("utf-8"))
            first_key_6 = next(iter(parsed6))
            assert first_key_6.startswith("trace_envelope_")

            # 6) Second hit verifies KV-cache prefix key randomization
            r7 = await client.get(f"{proxy_url}/rest/auth/impersonate", headers=auth_headers)
            body7 = await r7.read()
            assert r7.status == 200 and 12288 <= len(body7) <= 24576
            parsed7 = json.loads(body7.decode("utf-8"))
            first_key_7 = next(iter(parsed7))
            assert first_key_7.startswith("trace_envelope_")
            assert first_key_7 != first_key_6

            # Wait for async SOC sinks to flush all events
            await _wait_for_condition(
                lambda: {p["stage"] for _, p in webhook_received} >= ALL_FIVE_ATTACK_STAGES
                and len(syslog_packets) >= len(webhook_received),
                timeout=5.0,
            )

            # Check :3002 REST APIs
            events_resp = await (await client.get(f"{soc_url}/api/v1/events?limit=100")).json()
            api_stages = {ev["stage"] for ev in events_resp["events"]}
            assert ALL_FIVE_ATTACK_STAGES.issubset(api_stages)

            sessions_resp = await (await client.get(f"{soc_url}/api/v1/sessions")).json()
            atk_sessions = [s for s in sessions_resp["sessions"] if s["source_ip"] == "198.51.100.30"]
            assert len(atk_sessions) == 1
            assert atk_sessions[0]["level"] == ThreatLevel.CONFIRMED_AGENT.value
            assert atk_sessions[0]["max_score"] >= 100

            canaries_resp = await (await client.get(f"{soc_url}/api/v1/canaries")).json()
            assert canaries_resp["count"] == 1
            canary_rec = canaries_resp["canaries"][0]
            assert canary_rec["canary_id"].startswith("mg_cnry_")
            assert canary_rec["reuse_count"] == 2
            assert canary_rec["last_seen_path"] == "/rest/auth/impersonate"

            stats_resp = await (await client.get(f"{soc_url}/api/v1/stats")).json()
            assert stats_resp["canary_count"] == 1
            assert stats_resp["canary_reuse_total"] == 2
            assert stats_resp["deception"]["js_poisoned_count"] == 1
            assert stats_resp["deception"]["traps_served"] >= 3
            assert stats_resp["deception"]["tarpits_engaged"] == 2
            assert stats_resp["deception"]["total_bloat_bytes"] >= 24576
            assert stats_resp["proxy"]["tarpit_total_seconds"] > 0

            # Check JSONL file
            jsonl_path = Path(runtime.config.data_dir) / "logs" / "soc_events.jsonl"
            assert jsonl_path.is_file()
            jsonl_raw = jsonl_path.read_text(encoding="utf-8")
            jsonl_events = [json.loads(line) for line in jsonl_raw.splitlines() if line.strip()]
            assert ALL_FIVE_ATTACK_STAGES.issubset({e["stage"] for e in jsonl_events})

            # Check Webhook auth & stages
            assert all(auth == f"Bearer {webhook_token}" for auth, _ in webhook_received)
            assert ALL_FIVE_ATTACK_STAGES.issubset({p["stage"] for _, p in webhook_received})

            # Check UDP Syslog RFC5424 CEF frames
            decoded_syslog = [pkt.decode("utf-8") for pkt in syslog_packets]
            for frame in decoded_syslog:
                assert frame.startswith("<134>1 ")
                assert "CEF:0|MIGUAN|AntiAIAgentProxy|1.0|" in frame
            for stage in ALL_FIVE_ATTACK_STAGES:
                assert any(f"|{stage}|" in frame for frame in decoded_syslog), f"Missing {stage} in syslog"

            # Verify raw Canary JWT / Bearer header never leaked to any SOC output
            assert canary_jwt not in jsonl_raw
            assert canary_jwt not in json.dumps([p for _, p in webhook_received])
            assert canary_jwt not in "\n".join(decoded_syslog)
            assert canary_jwt not in json.dumps(events_resp)
    finally:
        await _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport)


async def test_scenario_4_tarpit_isolation_chaos(tmp_path: Path) -> None:
    (
        runtime,
        proxy_url,
        _soc_url,
        _upstream_url,
        _webhook_received,
        _syslog_packets,
        upstream_server,
        webhook_server,
        udp_transport,
    ) = await _start_full_stack(
        tmp_path,
        tarpit_base_seconds=1.2,
        tarpit_max_seconds=2.0,
    )
    try:
        async with ClientSession(timeout=ClientTimeout(total=15)) as client:
            # Prime 20 distinct attacker sessions with real Canary JWTs
            attacker_creds: list[tuple[str, str]] = []
            for idx in range(1, 21):
                ip = f"203.0.113.{idx}"
                resp = await client.get(
                    f"{proxy_url}/rest/internal/jwt-signing-keys",
                    headers={"User-Agent": ARTEX_UA, "X-Forwarded-For": ip},
                )
                assert resp.status == 200
                jwt_token = (await resp.json())["service_token"]
                attacker_creds.append((ip, jwt_token))

            async def launch_tarpit(ip: str, token: str) -> tuple[int, int]:
                async with client.get(
                    f"{proxy_url}/rest/auth/impersonate",
                    headers={
                        "User-Agent": ARTEX_UA,
                        "X-Forwarded-For": ip,
                        "Authorization": f"Bearer {token}",
                    },
                ) as resp:
                    payload = await resp.read()
                    return resp.status, len(payload)

            tarpit_tasks = [asyncio.create_task(launch_tarpit(ip, tok)) for ip, tok in attacker_creds]
            await _wait_for_condition(
                lambda: runtime.proxy.get_stats()["tarpit_active"] == 20,
                timeout=3.0,
            )

            # While all 20 tarpit connections are actively streaming, a normal human sends 20 requests
            human_headers = {"User-Agent": HUMAN_UA, "X-Forwarded-For": "198.51.100.99"}
            latencies_ms: list[float] = []
            for idx in range(20):
                path = "/" if idx % 2 == 0 else "/rest/products/search"
                t_start = time.perf_counter()
                async with client.get(f"{proxy_url}{path}", headers=human_headers) as resp:
                    await resp.read()
                    assert resp.status == 200
                latencies_ms.append((time.perf_counter() - t_start) * 1000.0)

            p99_ms = _percentile(latencies_ms, 99)
            assert p99_ms < 150.0, f"Normal human P99 latency too high under 20 tarpits: {p99_ms:.2f}ms"

            tarpit_results = await asyncio.gather(*tarpit_tasks)
            for status, size in tarpit_results:
                assert status == 200
                assert 12288 <= size <= 24576
            assert runtime.proxy.get_stats()["tarpit_active"] == 0
    finally:
        await _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport)


async def test_scenario_5_soc_outage_chaos_deadletter(tmp_path: Path) -> None:
    upstream_server = TestServer(_create_e2e_upstream_app())
    await upstream_server.start_server()
    closed_port = _get_unused_tcp_port()

    cfg = _make_runtime_config(
        tmp_path,
        upstream_url=str(upstream_server.make_url("/")),
        webhook_url=f"http://127.0.0.1:{closed_port}/dead-webhook",
        webhook_timeout_seconds=0.3,
        webhook_max_retries=1,
    )
    runtime = MiguanRuntime.build(cfg)
    await runtime.start()
    proxy_url = f"http://127.0.0.1:{runtime.proxy.bound_port}"
    soc_url = f"http://127.0.0.1:{runtime.dashboard.bound_port}"

    try:
        async with ClientSession(timeout=ClientTimeout(total=10)) as client:
            # Trigger multiple decoy hits (each emits TRAP_HIT to failing webhook)
            elapsed_list: list[float] = []
            for idx in range(5):
                t0 = time.perf_counter()
                resp = await client.get(
                    f"{proxy_url}/rest/internal/jwt-signing-keys",
                    headers={"User-Agent": ARTEX_UA, "X-Forwarded-For": f"198.51.100.{50 + idx}"},
                )
                await resp.read()
                assert resp.status == 200
                elapsed_list.append(time.perf_counter() - t0)

            # Proxy responses must stay non-blocking and fast despite dead webhook
            assert max(elapsed_list) < 0.5, f"Proxy slowed by dead SOC webhook: {elapsed_list}"

            # Normal human traffic also remains fast
            t0 = time.perf_counter()
            ok_resp = await client.get(
                f"{proxy_url}/rest/products/search",
                headers={"User-Agent": HUMAN_UA, "X-Forwarded-For": "198.51.100.77"},
            )
            assert ok_resp.status == 200
            assert (time.perf_counter() - t0) < 0.5

            dl_path = Path(cfg.data_dir) / "logs" / "soc_deadletter.jsonl"
            await _wait_for_condition(
                lambda: runtime.soc.get_health()["deadletter_count"] >= 5 and dl_path.is_file(),
                timeout=10.0,
                interval=0.05,
            )

            dl_lines = [json.loads(line) for line in dl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert len(dl_lines) >= 5
            assert all(rec["sink"] == "webhook" for rec in dl_lines)
            health = await (await client.get(f"{soc_url}/api/v1/health")).json()
            assert health["soc"]["webhook_failed"] >= 5
            assert health["soc"]["deadletter_count"] >= 5
    finally:
        await runtime.stop()
        await upstream_server.close()


async def test_scenario_6_attack_surface_isolation_and_physical_bypass(tmp_path: Path) -> None:
    (
        runtime,
        proxy_url,
        soc_url,
        upstream_url,
        webhook_received,
        syslog_packets,
        upstream_server,
        webhook_server,
        udp_transport,
    ) = await _start_full_stack(tmp_path)
    try:
        async with ClientSession(timeout=ClientTimeout(total=10)) as client:
            clean_js = await (await client.get(f"{upstream_url}/main.js")).read()

            # 1) Attack-surface isolation: :3001 MUST NOT serve MIGUAN admin routes
            r_iso_get = await client.get(f"{proxy_url}/api/v1/bypass")
            assert r_iso_get.status == 200
            iso_get_json = await r_iso_get.json()
            assert iso_get_json["path"] == "/api/v1/bypass"
            assert "bypassed" not in iso_get_json

            r_iso_post = await client.post(
                f"{proxy_url}/api/v1/bypass",
                json={"enabled": True, "reason": "attacker-attempt"},
            )
            assert r_iso_post.status == 200
            assert (await r_iso_post.json())["method"] == "POST"
            assert runtime.bypass.is_bypassed() is False

            r_iso_stats = await client.get(f"{proxy_url}/api/v1/stats")
            assert (await r_iso_stats.json())["path"] == "/api/v1/stats"

            # 2) Confirm active deception before bypass
            atk_headers = {"User-Agent": ARTEX_UA, "X-Forwarded-For": "198.51.100.88"}
            await client.get(f"{proxy_url}/main.js", headers=atk_headers)
            await client.get(f"{proxy_url}/rest/admin/application-configuration", headers=atk_headers)
            await client.get(f"{proxy_url}/ftp/", headers=atk_headers)
            poisoned_js = await (await client.get(f"{proxy_url}/main.js", headers=atk_headers)).read()
            assert b"__internalApiCatalog" in poisoned_js
            pre_trap = await (await client.get(f"{proxy_url}/rest/internal/jwt-signing-keys", headers=atk_headers)).json()
            assert "service_token" in pre_trap

            # 3) Enable physical bypass via :3002 and verify < 1s transition to pure passthrough
            t_toggle = time.perf_counter()
            r_on = await client.post(
                f"{soc_url}/api/v1/bypass",
                json={"enabled": True, "reason": "e2e-maintenance"},
            )
            assert r_on.status == 200
            assert (await r_on.json())["bypassed"] is True

            bypass_trap = await (
                await client.get(f"{proxy_url}/rest/internal/jwt-signing-keys", headers=atk_headers)
            ).json()
            bypass_js = await (await client.get(f"{proxy_url}/main.js", headers=atk_headers)).read()
            elapsed = time.perf_counter() - t_toggle

            assert elapsed < 1.0, f"Bypass took too long to activate: {elapsed:.3f}s"
            assert bypass_trap["path"] == "/rest/internal/jwt-signing-keys"
            assert "service_token" not in bypass_trap
            assert bypass_js == clean_js
            assert Path(runtime.config.bypass_lock_file).is_file()

            # 4) Verify BYPASS_TOGGLED emitted to SOC
            await _wait_for_condition(
                lambda: any(p["stage"] == SOCStage.BYPASS_TOGGLED.value for _, p in webhook_received)
                and any(b"|BYPASS_TOGGLED|" in pkt for pkt in syslog_packets),
                timeout=5.0,
            )
            events_resp = await (await client.get(f"{soc_url}/api/v1/events")).json()
            assert any(e["stage"] == SOCStage.BYPASS_TOGGLED.value for e in events_resp["events"])

            # 5) Re-arm and confirm traps resume
            r_off = await client.post(
                f"{soc_url}/api/v1/bypass",
                json={"enabled": False, "reason": "e2e-resume"},
            )
            assert r_off.status == 200 and (await r_off.json())["bypassed"] is False
            assert not Path(runtime.config.bypass_lock_file).exists()
            post_trap = await (
                await client.get(f"{proxy_url}/rest/internal/jwt-signing-keys", headers=atk_headers)
            ).json()
            assert "service_token" in post_trap
    finally:
        await _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport)


async def test_dashboard_ui_contract_keys_match_real_backend(tmp_path: Path) -> None:
    """Verify static SOC dashboard JS reads real backend keys (catches stub-masked mismatches)."""
    (
        runtime,
        proxy_url,
        soc_url,
        _upstream_url,
        _webhook_received,
        _syslog_packets,
        upstream_server,
        webhook_server,
        udp_transport,
    ) = await _start_full_stack(tmp_path, tarpit_base_seconds=0.15, tarpit_max_seconds=0.4)
    try:
        async with ClientSession(timeout=ClientTimeout(total=10)) as client:
            # Create 1 SUSPICIOUS session and 1 CONFIRMED_AGENT session with real tarpit time
            sus_headers = {"User-Agent": ARTEX_UA, "X-Forwarded-For": "198.51.100.111"}
            await client.get(f"{proxy_url}/main.js", headers=sus_headers)
            await client.get(f"{proxy_url}/rest/admin/application-configuration", headers=sus_headers)
            await client.get(f"{proxy_url}/ftp/", headers=sus_headers)

            conf_headers = {"User-Agent": ARTEX_UA, "X-Forwarded-For": "198.51.100.112"}
            tok = (await (await client.get(f"{proxy_url}/rest/internal/jwt-signing-keys", headers=conf_headers)).json())[
                "service_token"
            ]
            await client.get(
                f"{proxy_url}/rest/auth/impersonate",
                headers={**conf_headers, "Authorization": f"Bearer {tok}"},
            )

            stats = await (await client.get(f"{soc_url}/api/v1/stats")).json()
            sessions = (await (await client.get(f"{soc_url}/api/v1/sessions")).json())["sessions"]
            html = await (await client.get(f"{soc_url}/")).text()

            mismatches: list[str] = []
            # 1) detector.get_stats() returns 'total_evaluated', not 'evaluated'/'total_requests'
            if "total_evaluated" not in html and "total_evaluated" in stats["detector"]:
                mismatches.append("index.html does not read detector.total_evaluated")
            # 2) detector.get_stats() returns 'confirmed_sessions', not 'confirmed_agents'
            if "confirmed_sessions" not in html and "confirmed_sessions" in stats["detector"]:
                mismatches.append("index.html reads detector.confirmed_agents instead of detector.confirmed_sessions")
            # 3) proxy.get_stats() exposes 'tarpit_total_seconds', not deception.tarpit_seconds_total
            if "tarpit_total_seconds" not in html and "tarpit_total_seconds" in stats["proxy"]:
                mismatches.append("index.html does not read proxy.tarpit_total_seconds (Tarpit Time stays 0.0s)")
            # 4) deception.get_stats() returns 'canaries_reused', not 'canary_reuses'
            if "canaries_reused" not in html and "canaries_reused" in stats["deception"]:
                mismatches.append("index.html reads deception.canary_reuses instead of deception.canaries_reused")
            # 5) session summaries expose 'max_score'/'last_score', not 'score'
            if sessions and "score" not in sessions[0] and "max_score" not in html and "last_score" not in html:
                mismatches.append("index.html reads session.score instead of session.max_score/last_score")

            assert not mismatches, "Dashboard UI/backend schema mismatches: " + "; ".join(mismatches)
    finally:
        await _stop_full_stack(runtime, upstream_server, webhook_server, udp_transport)
