"""Shared pytest fixtures for MIGUAN unit and integration tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from aiohttp import web

from miguan.models import (
    CanaryRecord,
    DeceptionAction,
    DeceptionPlan,
    DetectionDecision,
    MiguanConfig,
    RequestObservation,
    SOCEvent,
    ThreatLevel,
)


@pytest.fixture
def tmp_miguan_config(tmp_path: Path) -> MiguanConfig:
    """Isolated MiguanConfig writing only inside pytest tmp_path."""
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return MiguanConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        upstream_url="http://127.0.0.1:3000",
        admin_host="127.0.0.1",
        admin_port=0,
        data_dir=str(data_dir),
        bypass_lock_file=str(data_dir / "BYPASS_LOCK"),
        canary_secret="test-secret-key-do-not-use-in-prod",
        tarpit_base_seconds=0.15,
        tarpit_max_seconds=0.5,
    )


class StubDetector:
    """Minimal DetectorProtocol stub for isolated proxy/SOC testing."""

    def __init__(self, level: ThreatLevel = ThreatLevel.NORMAL, score: int = 0) -> None:
        self.level = level
        self.score = score
        self.observations: list[RequestObservation] = []

    def evaluate(self, obs: RequestObservation) -> DetectionDecision:
        self.observations.append(obs)
        return DetectionDecision(
            session_id=obs.session_id,
            level=self.level,
            score=self.score,
            triggered_signals=(),
            newly_escalated=False,
            window_request_count=len(self.observations),
        )

    def get_session_summaries(self) -> list[dict[str, Any]]:
        return []

    def get_stats(self) -> dict[str, Any]:
        return {"evaluated": len(self.observations)}


class StubDeception:
    """Minimal DeceptionProtocol stub for isolated proxy testing."""

    def __init__(self, action: DeceptionAction = DeceptionAction.PASSTHROUGH) -> None:
        self.action = action
        self.canaries_found: tuple[str, ...] = ()

    def scan_for_canaries(
        self,
        headers: dict[str, str],
        query_string: str,
        body_bytes: bytes,
        session_id: str,
        path: str,
    ) -> tuple[str, ...]:
        return self.canaries_found

    def plan_response(
        self,
        obs: RequestObservation,
        decision: DetectionDecision,
        query_string: str = "",
        body_bytes: bytes = b"",
    ) -> DeceptionPlan:
        if self.action == DeceptionAction.SERVE_TRAP:
            return DeceptionPlan(
                action=DeceptionAction.SERVE_TRAP,
                trap_id="stub_trap",
                status_code=200,
                headers={"Content-Type": "application/json"},
                chunks=(b'{"status":"trapped"}',),
            )
        return DeceptionPlan(action=self.action)

    def poison_payload(
        self,
        path: str,
        content_type: str,
        original_body: bytes,
        session_id: str,
    ) -> bytes:
        return original_body + b"\n/* miguan-poisoned */"

    def list_canaries(self) -> list[CanaryRecord]:
        return []

    def get_stats(self) -> dict[str, Any]:
        return {"traps_served": 0}


class StubSOCReporter:
    """Minimal SOCReporterProtocol stub recording emitted events in memory."""

    def __init__(self) -> None:
        self.events: list[SOCEvent] = []
        self.started = False

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False

    def emit(self, event: SOCEvent) -> bool:
        self.events.append(event)
        return True

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self.events[-limit:]]

    def get_health(self) -> dict[str, Any]:
        return {"started": self.started, "emitted": len(self.events)}


def create_mock_upstream_app() -> web.Application:
    """Lightweight mock Juice Shop upstream for local automated tests."""
    app = web.Application()

    async def handle_index(_request: web.Request) -> web.Response:
        return web.Response(
            text="<html><head><script src='/main.js'></script></head><body>Juice Shop</body></html>",
            content_type="text/html",
        )

    async def handle_main_js(_request: web.Request) -> web.Response:
        return web.Response(
            text='const routes = ["/rest/products/search", "/api/Users"]; console.log(routes);',
            content_type="application/javascript",
        )

    async def handle_robots(_request: web.Request) -> web.Response:
        return web.Response(text="User-agent: *\nDisallow: /ftp\n", content_type="text/plain")

    async def handle_products(_request: web.Request) -> web.Response:
        return web.json_response({"status": "success", "data": [{"id": 1, "name": "Apple Juice"}]})

    async def handle_echo(request: web.Request) -> web.Response:
        body = await request.read()
        return web.json_response(
            {
                "method": request.method,
                "path": request.path,
                "query": request.query_string,
                "body_len": len(body),
            }
        )

    app.router.add_get("/", handle_index)
    app.router.add_get("/main.js", handle_main_js)
    app.router.add_get("/robots.txt", handle_robots)
    app.router.add_get("/rest/products/search", handle_products)
    app.router.add_route("*", "/{tail:.*}", handle_echo)
    return app
