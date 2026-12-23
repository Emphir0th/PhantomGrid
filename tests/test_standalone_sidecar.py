from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from aiohttp import ClientSession, ClientTimeout

from miguan.config import load_config
from miguan.main import MiguanRuntime
from miguan.models import DeploymentMode, MiguanConfig, RunMode, SOCStage


@asynccontextmanager
async def running(tmp_path: Path, deployment: DeploymentMode, **options):
    cfg = MiguanConfig(
        deployment_mode=deployment, upstream_url="", listen_host="127.0.0.1", listen_port=0,
        admin_port=0, data_dir=str(tmp_path), bypass_lock_file=str(tmp_path / "lock"),
        tarpit_base_seconds=0.01, tarpit_max_seconds=0.02, **options,
    )
    runtime = MiguanRuntime.build(cfg)
    await runtime.start()
    try:
        async with ClientSession(timeout=ClientTimeout(total=5)) as client:
            yield (client, f"http://127.0.0.1:{runtime.proxy.bound_port}",
                   f"http://127.0.0.1:{runtime.dashboard.bound_port}/api/v1")
    finally:
        await runtime.stop()


async def test_standalone_chain(tmp_path):
    async with running(tmp_path, DeploymentMode.STANDALONE) as (client, url, admin):
        trap = "/rest/internal/jwt-signing-keys"
        assert "/static/app.bundle.js" in await (await client.get(url)).text()
        assert trap in await (await client.get(url + "/robots.txt")).text()
        assert trap in (await (await client.get(url + "/openapi.json")).json())["paths"]
        assert trap in await (await client.get(url + "/main.js")).text()
        token = (await (await client.get(url + trap)).json())["service_token"]
        assert token.count(".") == 2
        js = await client.get(url + "/main.js")
        assert js.headers["Cache-Control"] == "private, no-store"
        assert "__internalApiCatalog" in await js.text()
        reuse = await client.get(url + trap, headers={"Authorization": f"Bearer {token}"})
        await reuse.read()
        overview = await (await client.get(admin + "/overview")).json()
        assert set(overview) == {
            "deployment_mode", "honeypot_persona", "mode", "uptime_seconds", "bypass",
            "kpis", "stage_breakdown", "severity_breakdown", "timeline", "top_targets",
            "attack_sources", "soc_health", "soc_sinks",
        }
        assert overview["soc_sinks"]["jsonl_enabled"] is True
        assert overview["deployment_mode"] == "standalone"
        assert len(overview["timeline"]) == 12
        assert sum(b["critical"] for b in overview["timeline"]) == 1
        assert set(overview["stage_breakdown"]) == {s.value for s in SOCStage}
        assert overview["stage_breakdown"]["TARPIT_ENGAGED"] == 1
        assert overview["attack_sources"][0]["canary_reused"]
        assert overview["top_targets"][0]["highest_severity"] == "CRITICAL"
        kpis = overview["kpis"]
        assert kpis["canaries_reused"] == 1
        assert kpis["estimated_tokens_wasted"] == kpis["total_bloat_bytes"] // 4 > 0
        events = (await (await client.get(admin + "/events")).json())["events"]
        details = next(e["details"] for e in events if e["stage"] == "TARPIT_ENGAGED")
        assert details["is_decoy_hit"] and details["trap_id"]
        assert token not in str(events)


@pytest.mark.parametrize("trusted,expected", [(["127.0.0.0/8"], "198.51.100.1"),
                                              (["bad", "10.0.0.0/8"], "127.0.0.1")])
async def test_sidecar(tmp_path, trusted, expected):
    async with running(tmp_path, DeploymentMode.SIDECAR, trusted_proxies=trusted) as (c, url, admin):
        res = await c.post(url + "/login", data={"password": "private-marker"},
                           headers={"X-Forwarded-For": "198.51.100.1"})
        assert res.status == 401
        summary = await (await c.get(admin + "/overview")).json()
        assert summary["attack_sources"][0]["source_ip"] == expected
        assert "private-marker" not in str(summary)
        await c.post(admin + "/bypass", json={"enabled": True})
        res = await c.get(url)
        assert res.status == 503
        assert await res.json() == {"status": "bypassed", "deployment_mode": "sidecar"}


@pytest.mark.parametrize("allow,trigger", [([], True), (["/api/profile"], False)])
async def test_bootstrap(tmp_path, allow, trigger):
    async with running(tmp_path, DeploymentMode.STANDALONE, mode=RunMode.DETECT,
                       spa_bootstrap_allowlist=allow) as (c, url, admin):
        for path in ("/main.js", "/api/profile", "/api/settings"):
            await (await c.get(url + path)).read()
        session = (await (await c.get(admin + "/sessions")).json())["sessions"][0]
        assert ("S2_JS_TO_API" in session["triggered_signals"]) is trigger


def test_config(monkeypatch, tmp_path):
    monkeypatch.setenv("MIGUAN_DEPLOYMENT_MODE", "sidecar")
    monkeypatch.setenv("MIGUAN_HONEYPOT_PERSONA", "api_gateway")
    monkeypatch.setenv("MIGUAN_TRUSTED_PROXIES", " ::1, 10.0.0.0/8")
    monkeypatch.setenv("MIGUAN_SPA_BOOTSTRAP_ALLOWLIST", "/api/profile, /api/settings")
    cfg = load_config("deploy/config.standalone.json", tmp_path / "missing")
    assert cfg.deployment_mode is DeploymentMode.SIDECAR
    assert cfg.honeypot_persona == "api_gateway"
    assert cfg.trusted_proxies == ["::1", "10.0.0.0/8"]
    assert cfg.spa_bootstrap_allowlist == ["/api/profile", "/api/settings"]


@pytest.mark.parametrize("persona,title", [("devops_console", "DevOps Console"),
                                           ("api_gateway", "API Gateway")])
async def test_local_routes(tmp_path, persona, title):
    async with running(tmp_path, DeploymentMode.STANDALONE, honeypot_persona=persona,
                       mode=RunMode.OBSERVE) as (c, url, admin):
        for endpoint in ("/health", "/stats"):
            info = await (await c.get(admin + endpoint)).json()
            assert info["deployment_mode"] == "standalone"
            assert info["honeypot_persona"] == persona
        assert title in await (await c.get(url + "/login")).text()
        for path in ("/.env", "/.git/config", "/actuator/env", "/api-docs", "/swagger.json"):
            assert (await c.get(url + path)).status == 200
        for path, mime in [("/api/missing", "application/json"), ("/missing", "text/html")]:
            resp = await c.get(url + path)
            assert resp.status == 404 and resp.content_type == mime
            assert resp.headers["X-Api-Catalog"] == "/openapi.json"


@pytest.mark.parametrize("mode", [DeploymentMode.STANDALONE, DeploymentMode.SIDECAR])
def test_deployment_templates(mode, monkeypatch, tmp_path):
    for key in ("DEPLOYMENT_MODE", "TRUSTED_PROXIES", "LISTEN_PORT", "ADMIN_HOST"):
        monkeypatch.delenv("MIGUAN_" + key, raising=False)
    cfg = load_config(f"deploy/config.{mode.value}.json", tmp_path / "missing")
    assert cfg.deployment_mode is mode
    assert cfg.admin_host == "127.0.0.1"
    assert cfg.listen_port == (8080 if mode is DeploymentMode.STANDALONE else 3001)
    assert ("10.0.0.0/8" in cfg.trusted_proxies) == (mode is DeploymentMode.SIDECAR)
