"""Unit and integration tests for L4 Security SOC Pipeline & Dashboard."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
from typing import Any

from aiohttp import ClientSession, web

from miguan.interfaces import BypassControllerProtocol, SOCReporterProtocol
from miguan.models import (
    CanaryRecord,
    MiguanConfig,
    SOCEvent,
    SOCStage,
    ThreatLevel,
)
from miguan.soc import (
    RotatingJsonlSink,
    SOCDashboardServer,
    SOCReporter,
    SyslogSink,
    WebhookSink,
    format_cef,
    format_json_line,
    format_syslog_rfc5424,
)
from tests.conftest import StubDeception, StubDetector


class StubBypass:
    """Minimal BypassControllerProtocol stub for dashboard tests."""

    def __init__(self, bypassed: bool = False) -> None:
        self.bypassed = bypassed
        self.reason = "normal"
        self.calls: list[tuple[bool, str]] = []

    def is_bypassed(self) -> bool:
        return self.bypassed

    def set_bypass(self, enabled: bool, reason: str = "manual") -> bool:
        self.bypassed = enabled
        self.reason = reason
        self.calls.append((enabled, reason))
        return self.bypassed

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "bypassed": self.bypassed,
            "reason": self.reason,
        }


class RichStubDeception(StubDeception):
    """Deception stub returning CanaryRecord entries."""

    def __init__(self, canaries: list[CanaryRecord]) -> None:
        super().__init__()
        self._canaries = canaries

    def list_canaries(self) -> list[CanaryRecord]:
        return list(self._canaries)

    def get_stats(self) -> dict[str, Any]:
        return {
            "traps_served": 3,
            "canaries_issued": len(self._canaries),
            "canary_reuses": sum(c.reuse_count for c in self._canaries),
            "tarpit_seconds_total": 12.5,
            "bloat_bytes_total": 24576,
        }


def _make_event(
    *,
    stage: SOCStage = SOCStage.CANARY_REUSED,
    severity: str = "CRITICAL",
    score: int = 100,
    path_family: str = "/rest/auth/impersonate",
    canary_id: str | None = "mg_cnry_deadbeef1234",
    countermeasure: str = "tarpit",
    details: dict[str, Any] | None = None,
    timestamp_iso: str = "2026-12-22T12:00:00+00:00",
) -> SOCEvent:
    return SOCEvent(
        stage=stage,
        severity=severity,
        mitre_technique="T1078",
        session_id="sess_abc123",
        source_ip="10.0.0.42",
        threat_level=ThreatLevel.CONFIRMED_AGENT,
        score=score,
        method="POST",
        path_family=path_family,
        countermeasure=countermeasure,
        canary_id=canary_id,
        details=details or {},
        timestamp_iso=timestamp_iso,
    )


def test_cef_rfc5424_and_jsonl_formatting() -> None:
    assert isinstance(StubBypass(), BypassControllerProtocol)

    ev_low = _make_event(stage=SOCStage.RECON_DETECTED, severity="LOW", score=25)
    ev_med = _make_event(stage=SOCStage.GRAPH_POISONED, severity="MEDIUM", score=45)
    ev_high = _make_event(stage=SOCStage.TRAP_HIT, severity="HIGH", score=80)
    ev_crit = _make_event(
        stage=SOCStage.CANARY_REUSED,
        severity="CRITICAL",
        score=100,
        path_family="/api/v2/a=1|b\\c",
        details={"reason": "line1\nline2=val|pipe"},
    )

    assert "|RECON_DETECTED|" in format_cef(ev_low)
    assert "|3|src=" in format_cef(ev_low)
    assert "|5|src=" in format_cef(ev_med)
    assert "|8|src=" in format_cef(ev_high)

    cef = format_cef(ev_crit)
    assert cef.startswith("CEF:0|MIGUAN|AntiAIAgentProxy|1.0|CANARY_REUSED|")
    assert "|10|src=10.0.0.42 suser=sess_abc123 requestMethod=POST " in cef
    assert r"cs1=/api/v2/a\=1|b\\c" in cef
    assert "cs2=mg_cnry_deadbeef1234" in cef
    assert "cs3=tarpit" in cef
    assert "cs4=T1078" in cef
    assert "cn1=100" in cef
    assert r"reason\=line1\nline2\=val|pipe" in cef
    assert "\n" not in cef

    syslog_bytes = format_syslog_rfc5424(ev_crit)
    assert isinstance(syslog_bytes, bytes)
    syslog_str = syslog_bytes.decode("utf-8")
    assert syslog_str.startswith(
        "<134>1 2026-12-22T12:00:00+00:00 miguan-proxy MIGUAN - - - CEF:0|"
    )

    json_line = format_json_line(ev_crit)
    assert "\n" not in json_line
    parsed = json.loads(json_line)
    assert parsed == ev_crit.to_dict()


def test_rotating_jsonl_sink_writes_and_rotates(tmp_miguan_config: MiguanConfig) -> None:
    sink = RotatingJsonlSink(
        data_dir=tmp_miguan_config.data_dir,
        max_bytes=450,
        backups=2,
    )
    for idx in range(6):
        sink.write_event(
            _make_event(
                score=50 + idx,
                details={"seq": idx, "pad": "x" * 60},
            )
        )

    assert sink.events_path.is_file()
    b1 = Path(f"{sink.events_path}.1")
    b2 = Path(f"{sink.events_path}.2")
    b3 = Path(f"{sink.events_path}.3")
    assert b1.is_file()
    assert b2.is_file()
    assert not b3.exists()

    lines = sink.events_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 1
    assert json.loads(lines[-1])["details"]["seq"] == 5


async def test_webhook_sink_success_and_bearer_auth(
    tmp_miguan_config: MiguanConfig,
) -> None:
    received: list[tuple[str | None, dict[str, Any]]] = []

    async def handle_webhook(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization")
        payload = await request.json()
        received.append((auth, payload))
        return web.json_response({"ok": True}, status=200)

    app = web.Application()
    app.router.add_post("/soc", handle_webhook)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    jsonl = RotatingJsonlSink(tmp_miguan_config.data_dir)
    sink = WebhookSink(
        url=f"http://127.0.0.1:{port}/soc",
        token="super-secret-bearer",
        timeout_seconds=1.5,
        max_retries=2,
        base_backoff_seconds=0.02,
        deadletter_fn=jsonl.write_deadletter,
    )
    try:
        ev = _make_event()
        ok = await sink.send(ev)
        assert ok is True
        assert sink.webhook_ok == 1
        assert sink.webhook_failed == 0
        assert jsonl.deadletter_count == 0
        assert len(received) == 1
        assert received[0][0] == "Bearer super-secret-bearer"
        assert received[0][1]["event_id"] == ev.event_id
    finally:
        await sink.close()
        await runner.cleanup()


async def test_webhook_sink_500_and_unreachable_write_deadletter(
    tmp_miguan_config: MiguanConfig,
) -> None:
    attempts = 0

    async def handle_fail(_request: web.Request) -> web.Response:
        nonlocal attempts
        attempts += 1
        return web.Response(status=500, text="internal error")

    app = web.Application()
    app.router.add_post("/soc", handle_fail)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    jsonl = RotatingJsonlSink(tmp_miguan_config.data_dir)
    sink_500 = WebhookSink(
        url=f"http://127.0.0.1:{port}/soc",
        timeout_seconds=1.0,
        max_retries=2,
        base_backoff_seconds=0.02,
        deadletter_fn=jsonl.write_deadletter,
    )

    # Bind and close an ephemeral socket to get an unreachable port
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()

    sink_down = WebhookSink(
        url=f"http://127.0.0.1:{closed_port}/soc",
        timeout_seconds=0.5,
        max_retries=1,
        base_backoff_seconds=0.02,
        deadletter_fn=jsonl.write_deadletter,
    )

    try:
        ev1 = _make_event(details={"case": "http_500"})
        ok1 = await sink_500.send(ev1)
        assert ok1 is False
        assert attempts == 3  # 1 initial + 2 retries
        assert sink_500.webhook_failed == 1

        ev2 = _make_event(details={"case": "conn_refused"})
        ok2 = await sink_down.send(ev2)
        assert ok2 is False
        assert sink_down.webhook_failed == 1

        assert jsonl.deadletter_count == 2
        dl_lines = jsonl.deadletter_path.read_text(encoding="utf-8").splitlines()
        assert len(dl_lines) == 2
        rec1 = json.loads(dl_lines[0])
        rec2 = json.loads(dl_lines[1])
        assert rec1["error"] == "http_500"
        assert rec1["event"]["event_id"] == ev1.event_id
        assert rec2["error"] == "timeout" or rec2["error"].startswith("client_error:")
        assert rec2["event"]["event_id"] == ev2.event_id
    finally:
        await sink_500.close()
        await sink_down.close()
        await runner.cleanup()


async def test_syslog_udp_and_tcp_delivery() -> None:
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_sock.settimeout(1.0)
    udp_port = udp_sock.getsockname()[1]

    udp_sink = SyslogSink(host="127.0.0.1", port=udp_port, protocol="udp")
    try:
        ev = _make_event(stage=SOCStage.TARPIT_ENGAGED, severity="HIGH")
        ok = await udp_sink.send(ev)
        assert ok is True
        assert udp_sink.syslog_ok == 1
        data, _addr = udp_sock.recvfrom(4096)
        decoded = data.decode("utf-8")
        assert decoded.startswith("<134>1 ")
        assert "CEF:0|MIGUAN|AntiAIAgentProxy|1.0|TARPIT_ENGAGED|" in decoded
    finally:
        await udp_sink.close()
        udp_sock.close()

    tcp_received: list[bytes] = []

    async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = await reader.readline()
        tcp_received.append(line)
        writer.close()
        await writer.wait_closed()

    tcp_server = await asyncio.start_server(handle_tcp, "127.0.0.1", 0)
    tcp_port = tcp_server.sockets[0].getsockname()[1]
    tcp_sink = SyslogSink(host="127.0.0.1", port=tcp_port, protocol="tcp", timeout_seconds=1.0)
    try:
        ok_tcp = await tcp_sink.send(_make_event(stage=SOCStage.TRAP_HIT))
        assert ok_tcp is True
        assert tcp_sink.syslog_ok == 1
        await asyncio.sleep(0.05)
        assert len(tcp_received) == 1
        assert b"CEF:0|MIGUAN|AntiAIAgentProxy|1.0|TRAP_HIT|" in tcp_received[0]
    finally:
        await tcp_sink.close()
        tcp_server.close()
        await tcp_server.wait_closed()


async def test_reporter_queue_overflow_drops_gracefully_and_drains(
    tmp_miguan_config: MiguanConfig,
) -> None:
    tmp_miguan_config.soc_queue_maxsize = 3
    reporter = SOCReporter(tmp_miguan_config)
    assert isinstance(reporter, SOCReporterProtocol)

    # Emit 5 events before start() so queue fills at 3 and drops 2 synchronously
    results = [
        reporter.emit(
            _make_event(
                score=i,
                timestamp_iso=f"2026-12-22T12:00:0{i}+00:00",
            )
        )
        for i in range(5)
    ]
    assert results == [True, True, True, False, False]

    health_before = reporter.get_health()
    assert health_before["started"] is False
    assert health_before["queue_depth"] == 3
    assert health_before["emitted_count"] == 3
    assert health_before["dropped_count"] == 2

    recent = reporter.get_recent_events(limit=2)
    assert len(recent) == 2
    # Newest first
    assert recent[0]["score"] == 2
    assert recent[1]["score"] == 1

    await reporter.start()
    await reporter.stop()

    health_after = reporter.get_health()
    assert health_after["started"] is False
    assert health_after["queue_depth"] == 0
    assert health_after["delivered_count"] == 3

    jsonl_path = Path(tmp_miguan_config.data_dir) / "logs" / "soc_events.jsonl"
    assert jsonl_path.is_file()
    assert len(jsonl_path.read_text(encoding="utf-8").splitlines()) == 3


async def test_dashboard_api_endpoints_and_bypass_toggle(
    tmp_miguan_config: MiguanConfig,
) -> None:
    bypass = StubBypass(bypassed=False)
    detector = StubDetector(level=ThreatLevel.SUSPICIOUS, score=55)
    canaries = [
        CanaryRecord(
            canary_id="mg_cnry_0011223344556677",
            session_id="sess_01",
            source_ip="10.0.0.99",
            trap_id="jwt_signing_keys",
            issued_at_iso="2026-12-22T11:55:00+00:00",
            reuse_count=2,
            last_seen_iso="2026-12-22T11:58:00+00:00",
            last_seen_path="/rest/auth/impersonate",
        )
    ]
    deception = RichStubDeception(canaries=canaries)
    reporter = SOCReporter(tmp_miguan_config)
    await reporter.start()

    reporter.emit(
        _make_event(
            stage=SOCStage.RECON_DETECTED,
            severity="MEDIUM",
            score=45,
            timestamp_iso="2026-12-22T11:50:00+00:00",
        )
    )
    reporter.emit(
        _make_event(
            stage=SOCStage.CANARY_REUSED,
            severity="CRITICAL",
            score=100,
            timestamp_iso="2026-12-22T11:59:00+00:00",
        )
    )

    dashboard = SOCDashboardServer(
        config=tmp_miguan_config,
        bypass=bypass,
        detector=detector,
        deception=deception,
        soc=reporter,
        proxy_stats_fn=lambda: {"total_requests": 42, "proxied_requests": 38},
    )
    await dashboard.start()
    assert dashboard.bound_port is not None
    base = f"http://127.0.0.1:{dashboard.bound_port}"

    try:
        async with ClientSession() as client:
            async with client.get(f"{base}/") as resp:
                assert resp.status == 200
                assert "text/html" in resp.headers["Content-Type"]
                html = await resp.text()
                assert "MIGUAN" in html
                assert "EMERGENCY BYPASS" in html
                assert "https://" not in html and "http://" not in html

            async with client.get(f"{base}/api/v1/health") as resp:
                assert resp.status == 200
                health = await resp.json()
                assert health["status"] == "ok"
                assert health["proxy"]["total_requests"] == 42

            async with client.get(f"{base}/api/v1/stats") as resp:
                assert resp.status == 200
                stats = await resp.json()
                assert stats["proxy"]["total_requests"] == 42
                assert stats["canary_count"] == 1
                assert stats["canary_reuse_total"] == 2
                assert stats["bypass"]["bypassed"] is False

            async with client.get(f"{base}/api/v1/events?limit=10") as resp:
                assert resp.status == 200
                ev_data = await resp.json()
                assert ev_data["count"] == 2
                # Newest first
                assert ev_data["events"][0]["stage"] == "CANARY_REUSED"
                assert ev_data["events"][1]["stage"] == "RECON_DETECTED"

            async with client.get(f"{base}/api/v1/sessions") as resp:
                assert resp.status == 200
                sess_data = await resp.json()
                assert sess_data["sessions"] == []

            async with client.get(f"{base}/api/v1/canaries") as resp:
                assert resp.status == 200
                cn_data = await resp.json()
                assert cn_data["count"] == 1
                assert cn_data["canaries"][0]["canary_id"] == "mg_cnry_0011223344556677"

            async with client.get(f"{base}/api/v1/bypass") as resp:
                assert resp.status == 200
                assert (await resp.json())["bypassed"] is False

            async with client.post(
                f"{base}/api/v1/bypass",
                json={"enabled": True, "reason": "red-team-drill"},
            ) as resp:
                assert resp.status == 200
                toggled = await resp.json()
                assert toggled["bypassed"] is True
                assert toggled["reason"] == "red-team-drill"
                assert bypass.calls == [(True, "red-team-drill")]

            async with client.post(
                f"{base}/api/v1/bypass",
                json={"enabled": "invalid"},
            ) as resp:
                assert resp.status == 400

            async with client.get(f"{base}/api/v1/events?limit=10") as resp:
                assert resp.status == 200
                ev_data = await resp.json()
                assert ev_data["events"][0]["stage"] == "BYPASS_TOGGLED"
                assert ev_data["events"][0]["details"]["enabled"] is True
                assert ev_data["events"][0]["details"]["reason"] == "red-team-drill"
    finally:
        await dashboard.stop()
        await reporter.stop()
