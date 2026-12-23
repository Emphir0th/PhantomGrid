"""Isolated Local SOC Dashboard & Management API Server (:3002)."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
import json
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from aiohttp import web

from miguan.interfaces import (
    BypassControllerProtocol,
    DeceptionProtocol,
    DetectorProtocol,
    SOCReporterProtocol,
)
from miguan.models import MiguanConfig, SOCEvent, SOCStage, ThreatLevel
from miguan.soc.reporter import SOCReporter

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_INDEX_HTML_PATH = _STATIC_DIR / "index.html"


def _serialize_item(item: Any) -> Any:
    if is_dataclass(item) and not isinstance(item, type):
        return asdict(item)
    return item


def _event_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    stages = dict.fromkeys((s.value for s in SOCStage), 0)
    severity = dict.fromkeys(("LOW", "MEDIUM", "HIGH", "CRITICAL"), 0)
    ranks = {key: i for i, key in enumerate(severity)}
    targets: dict[str, dict[str, Any]] = {}
    current = int(time.time() // 60)
    buckets: dict[int, dict[str, Any]] = {
        minute: {"label": time.strftime("%H:%M", time.gmtime(minute * 60)),
                 "total": 0, "critical": 0, "high": 0, "medium": 0}
        for minute in range(current - 11, current + 1)
    }
    for event in events:
        stage = event.get("stage")
        if stage in stages:
            stages[stage] += 1
        level = event.get("severity", "LOW")
        if level not in severity:
            level = "LOW"
        severity[level] += 1
        path = event.get("path_family")
        if path:
            target = targets.setdefault(path, {"path_family": path, "hits": 0, "highest_severity": level})
            target["hits"] += 1
            if ranks[level] > ranks[target["highest_severity"]]:
                target["highest_severity"] = level
        try:
            stamp = datetime.fromisoformat(event.get("timestamp_iso", ""))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            bucket = buckets.get(int(stamp.timestamp() // 60))
        except (ValueError, TypeError, OverflowError, OSError):
            continue
        if bucket:
            bucket["total"] += 1
            if level != "LOW":
                bucket[level.lower()] += 1
    return {
        "stage_breakdown": stages,
        "severity_breakdown": severity,
        "timeline": list(buckets.values()),
        "top_targets": sorted(targets.values(), key=lambda item: -item["hits"])[:8],
    }


class SOCDashboardServer:
    """Isolated management & live SOC dashboard HTTP server bound to admin_host:admin_port."""

    def __init__(
        self,
        config: MiguanConfig,
        bypass: BypassControllerProtocol,
        detector: DetectorProtocol,
        deception: DeceptionProtocol,
        soc: SOCReporterProtocol,
        proxy_stats_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._started_at = time.monotonic()
        self._config = config
        self._bypass = bypass
        self._detector = detector
        self._deception = deception
        self._soc = soc
        self._proxy_stats_fn = proxy_stats_fn

        self._app = web.Application()
        self._register_routes()

        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self._bound_port: int | None = None
        self._cached_index_html: str | None = None

    @property
    def app(self) -> web.Application:
        return self._app

    @property
    def bound_port(self) -> int | None:
        return self._bound_port

    def _register_routes(self) -> None:
        self._app.router.add_get("/", self._handle_index)
        self._app.router.add_get("/api/v1/health", self._handle_health)
        self._app.router.add_get("/api/v1/overview", self._handle_overview)
        self._app.router.add_get("/api/v1/stats", self._handle_stats)
        self._app.router.add_get("/api/v1/events", self._handle_events)
        self._app.router.add_get("/api/v1/sessions", self._handle_sessions)
        self._app.router.add_get("/api/v1/canaries", self._handle_canaries)
        self._app.router.add_get("/api/v1/bypass", self._handle_get_bypass)
        self._app.router.add_post("/api/v1/bypass", self._handle_post_bypass)

    async def start(self) -> None:
        """Bind and start the isolated admin HTTP server."""
        if self._runner is not None:
            return
        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        self._site = web.TCPSite(
            self._runner,
            self._config.admin_host,
            self._config.admin_port,
        )
        await self._site.start()
        if self._site._server and self._site._server.sockets:
            sockname = self._site._server.sockets[0].getsockname()
            self._bound_port = int(sockname[1])

    async def stop(self) -> None:
        """Stop the dashboard HTTP server cleanly."""
        if self._runner is not None:
            await self._runner.cleanup()
        self._runner = None
        self._site = None
        self._bound_port = None

    async def _handle_index(self, _request: web.Request) -> web.Response:
        if self._cached_index_html is None:
            if not _INDEX_HTML_PATH.is_file():
                return web.Response(text="SOC dashboard UI missing", status=404)
            self._cached_index_html = _INDEX_HTML_PATH.read_text(encoding="utf-8")
        return web.Response(text=self._cached_index_html, content_type="text/html", charset="utf-8")

    async def _handle_health(self, _request: web.Request) -> web.Response:
        payload: dict[str, Any] = {
            "status": "ok",
            **self._deployment(),
            "bypass": self._bypass.status_snapshot(),
            "soc": self._soc.get_health(),
        }
        if self._proxy_stats_fn is not None:
            payload["proxy"] = self._proxy_stats_fn()
        return web.json_response(payload)

    async def _handle_stats(self, _request: web.Request) -> web.Response:
        bypass_snap = self._bypass.status_snapshot()
        det_stats = self._detector.get_stats()
        dec_stats = self._deception.get_stats()
        soc_health = self._soc.get_health()
        proxy_stats = self._proxy_stats_fn() if self._proxy_stats_fn is not None else {}
        canaries = self._deception.list_canaries()
        sessions = self._detector.get_session_summaries()

        return web.json_response(
            {
                **self._deployment(),
                "bypass": bypass_snap,
                "detector": det_stats,
                "deception": dec_stats,
                "soc": soc_health,
                "proxy": proxy_stats,
                "canary_count": len(canaries),
                "canary_reuse_total": sum(
                    getattr(c, "reuse_count", 0)
                    if not isinstance(c, dict)
                    else int(c.get("reuse_count", 0))
                    for c in canaries
                ),
                "session_count": len(sessions),
            }
        )

    def _deployment(self) -> dict[str, str]:
        return {
            "mode": self._config.mode.value,
            "deployment_mode": self._config.deployment_mode,
            "honeypot_persona": self._config.honeypot_persona,
        }

    def _soc_sinks(self) -> dict[str, Any]:
        syslog_host = (self._config.soc_syslog_host or "").strip()
        webhook_url = (self._config.soc_webhook_url or "").strip()
        webhook_target = ""
        if webhook_url:
            parsed = urlparse(webhook_url)
            webhook_target = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else "(configured)"
        raw_data_dir = Path(self._config.data_dir)
        display_dir = raw_data_dir.name if raw_data_dir.is_absolute() else raw_data_dir.as_posix().rstrip("/")
        display_dir = display_dir or "data"
        return {
            "syslog_enabled": bool(syslog_host),
            "syslog_target": f"{syslog_host}:{self._config.soc_syslog_port}" if syslog_host else "",
            "syslog_protocol": (self._config.soc_syslog_protocol or "udp").upper(),
            "webhook_enabled": bool(webhook_url),
            "webhook_target": webhook_target,
            "webhook_auth_configured": bool((self._config.soc_webhook_token or "").strip()),
            "jsonl_enabled": True,
            "jsonl_path": f"{display_dir}/logs/soc_events.jsonl",
            "dlq_path": f"{display_dir}/logs/deadletter.jsonl",
        }

    def _attack_sources(self) -> list[dict[str, Any]]:
        reused = [c for c in map(_serialize_item, self._deception.list_canaries()) if c.get("reuse_count")]
        ips = {c["source_ip"] for c in reused}
        ids = {c["session_id"] for c in reused}
        sources = [
            {**s, "canary_reused": s["source_ip"] in ips or s["session_id"] in ids
             or "S5_CANARY_REUSED" in s["triggered_signals"]}
            for s in self._detector.get_session_summaries()
        ]
        sources.sort(key=lambda s: (ThreatLevel(s["level"]).rank, s["max_score"], s["request_count"]),
                     reverse=True)
        return sources

    async def _handle_overview(self, _request: web.Request) -> web.Response:
        stats = {**self._detector.get_stats(), **self._deception.get_stats()}
        kpis = {key: stats.get(key, 0) for key in (
            "total_evaluated", "active_sessions", "normal_sessions", "suspicious_sessions",
            "confirmed_sessions", "js_poisoned_count", "traps_served", "tarpits_engaged",
            "canaries_issued", "canaries_reused", "total_bloat_bytes",
        )}
        proxy = self._proxy_stats_fn() if self._proxy_stats_fn else {}
        kpis["tarpit_total_seconds"] = proxy.get("tarpit_total_seconds", 0.0)
        kpis["estimated_tokens_wasted"] = int(kpis["total_bloat_bytes"] // 4)
        bypass = self._bypass.status_snapshot()
        return web.json_response({
            **self._deployment(),
            "uptime_seconds": round(time.monotonic() - self._started_at, 1),
            "bypass": {key: bypass[key] for key in ("bypassed", "reason", "updated_at_iso")},
            "kpis": kpis,
            **_event_summary(self._soc.get_recent_events(limit=500)),
            "attack_sources": self._attack_sources(),
            "soc_health": self._soc.get_health(),
            "soc_sinks": self._soc_sinks(),
        })

    async def _handle_events(self, request: web.Request) -> web.Response:
        raw_limit = request.query.get("limit", "100")
        try:
            limit = int(raw_limit)
        except ValueError:
            return web.json_response({"error": "invalid limit parameter"}, status=400)
        limit = max(1, min(500, limit))
        events = list(self._soc.get_recent_events(limit=limit))
        if not isinstance(self._soc, SOCReporter):
            events.sort(key=lambda ev: str(ev.get("timestamp_iso", "")), reverse=True)
        return web.json_response({"events": events, "count": len(events)})

    async def _handle_sessions(self, _request: web.Request) -> web.Response:
        sessions = self._detector.get_session_summaries()
        return web.json_response({"sessions": sessions, "count": len(sessions)})

    async def _handle_canaries(self, _request: web.Request) -> web.Response:
        canaries = [_serialize_item(c) for c in self._deception.list_canaries()]
        return web.json_response({"canaries": canaries, "count": len(canaries)})

    async def _handle_get_bypass(self, _request: web.Request) -> web.Response:
        return web.json_response(self._bypass.status_snapshot())

    async def _handle_post_bypass(self, request: web.Request) -> web.Response:
        origin = request.headers.get("Origin", "").strip()
        if origin and not (
            origin.startswith("http://127.0.0.1")
            or origin.startswith("http://localhost")
            or origin.startswith("http://[::1]")
        ):
            return web.json_response({"error": "cross-origin admin request forbidden"}, status=403)

        ctype = (request.content_type or "").lower()
        if ctype != "application/json":
            return web.json_response({"error": "Content-Type must be application/json"}, status=415)

        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            return web.json_response({"error": "invalid JSON body"}, status=400)

        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return web.json_response(
                {"error": "body must include boolean 'enabled'"},
                status=400,
            )

        enabled: bool = body["enabled"]
        raw_reason = body.get("reason", "dashboard")
        reason = (str(raw_reason).strip() or "dashboard")[:256]

        self._bypass.set_bypass(enabled, reason=reason)
        snapshot = self._bypass.status_snapshot()

        event = SOCEvent(
            stage=SOCStage.BYPASS_TOGGLED,
            severity="HIGH" if enabled else "MEDIUM",
            mitre_technique="T1562",
            session_id="admin",
            source_ip=request.remote or "127.0.0.1",
            threat_level=ThreatLevel.NORMAL,
            score=0,
            method="POST",
            path_family="/api/v1/bypass",
            countermeasure="bypass_enabled" if enabled else "bypass_disabled",
            details={"enabled": enabled, "reason": reason},
        )
        self._soc.emit(event)
        return web.json_response(snapshot)
