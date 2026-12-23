import asyncio
import gzip
import time
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest
from aiohttp import ClientSession, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from miguan.interfaces import BypassControllerProtocol
from miguan.models import DECOY_PATHS, DeceptionAction, DeceptionPlan, RunMode, SOCStage, ThreatLevel
from miguan.proxy import BypassController, MiguanProxyServer, build_observation
from miguan.proxy.session import extract_source_ip
from tests.conftest import StubDeception, StubDetector, StubSOCReporter, create_mock_upstream_app


@pytest.fixture
async def stack(tmp_miguan_config):
    cfg = tmp_miguan_config
    cfg.max_concurrent_requests = cfg.max_tarpit_slots = 1
    app = create_mock_upstream_app()
    hits = []

    @web.middleware
    async def record(request, handler):
        hits.append(request.path)
        if request.path == "/size":
            return web.json_response(sum([len(chunk) async for chunk in request.content.iter_any()]))
        if request.path == "/compressed.js":
            return web.Response(body=gzip.compress(b"original"), headers={
                "Content-Encoding": "gzip", "ETag": '"old"', "Content-Type": "application/javascript",
                "X-Requested-Encoding": request.headers.get("Accept-Encoding", ""),
            })
        if request.path == "/cookies":
            return web.Response(status=302, headers=[
                ("Location", "/"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"),
                ("Connection", "X-Hop"), ("X-Hop", "omit"),
            ])
        if request.path == "/headers":
            return web.json_response(dict(request.headers))
        return await handler(request)

    app.middlewares.append(record)
    async with TestServer(app) as upstream:
        cfg.upstream_url = str(upstream.make_url("/"))
        proxy = MiguanProxyServer(cfg, BypassController(cfg), StubDetector(), StubDeception(), StubSOCReporter())
        async with TestClient(TestServer(proxy.create_app())) as client:
            yield proxy, client, hits, upstream


async def test_transparent(stack):
    proxy, client, hits, _ = stack
    assert "Juice Shop" in await (await client.get("/")).text()
    products = await (await client.get("/rest/products/search")).json()
    assert products["data"][0]["name"] == "Apple Juice"
    result = await client.post("/echo?a=1&a=2", data=b"abc")
    assert await result.json() == {"method": "POST", "path": "/echo", "query": "a=1&a=2", "body_len": 3}
    response = await client.get("/cookies", allow_redirects=False)
    assert response.status == 302 and response.headers["Location"] == "/"
    assert response.headers.getall("Set-Cookie") == ["a=1", "b=2"]
    assert "X-Hop" not in response.headers
    client.session.cookie_jar.clear()
    assert "Cookie" not in await (await client.get("/headers")).json()
    assert await (await client.get("/compressed.js")).read() == b"original"
    await client.get("/api/v1/bypass")
    assert hits[-1] == "/api/v1/bypass"
    assert proxy.get_stats()["total_requests"] == len(hits)


async def test_bypass(stack):
    proxy, client, hits, _ = stack
    switch = proxy.bypass
    assert isinstance(switch, BypassControllerProtocol)
    proxy.deception.action = DeceptionAction.SERVE_TRAP
    path = DECOY_PATHS[0]
    lock = Path(proxy.config.bypass_lock_file)
    assert switch.set_bypass(True, "maintenance")
    assert switch.status_snapshot()["updated_at_iso"] in lock.read_text()
    lock.unlink()
    response = await client.post(path, data=b"raw")
    assert (await response.json())["body_len"] == 3
    assert not switch.set_bypass(False)
    lock.touch()
    assert (await (await client.get(path)).json())["path"] == path
    assert not proxy.detector.observations and not proxy.soc.events
    assert proxy.get_stats()["bypassed_requests"] == 2
    lock.unlink()
    assert (await (await client.get(path)).json())["status"] == "trapped"
    assert hits == [path, path]


@pytest.mark.parametrize("mode", [RunMode.OBSERVE, RunMode.DETECT])
@pytest.mark.parametrize("level,severity", [(ThreatLevel.SUSPICIOUS, "MEDIUM"), (ThreatLevel.CONFIRMED_AGENT, "HIGH")])
async def test_monitoring(stack, mode, level, severity):
    proxy, client, _, _ = stack
    proxy.config.mode = mode
    proxy.detector.level = level
    evaluate = proxy.detector.evaluate
    proxy.detector.evaluate = lambda obs: replace(evaluate(obs), newly_escalated=True)
    proxy.deception.plan_response = Mock(side_effect=AssertionError)
    assert "Juice Shop" in await (await client.get("/")).text()
    event, = proxy.soc.events
    assert (event.stage, event.severity, event.mitre_technique) == (SOCStage.RECON_DETECTED, severity, "T1595")
    proxy.deception.canaries_found = ("canary1", "canary2")
    await client.get("/")
    assert len(proxy.detector.observations) == len(proxy.soc.events) == 2
    event = proxy.soc.events[-1]
    assert (event.stage, event.severity, event.canary_id, event.mitre_technique) == (
        SOCStage.CANARY_REUSED, "CRITICAL", "canary1", "T1078",
    )


@pytest.mark.parametrize("path", ["/main.js", "/compressed.js"])
async def test_poison(stack, path):
    proxy, client, _, _ = stack
    proxy.deception.action = DeceptionAction.POISON_JS
    response = await client.get(path)
    body = await response.read()
    assert body.endswith(b"/* miguan-poisoned */")
    if path == "/compressed.js":
        assert body.startswith(b"original")
        assert response.headers["X-Requested-Encoding"] == "identity"
    assert response.content_length == len(body)
    assert all(key not in response.headers for key in ("ETag", "Content-Encoding", "Transfer-Encoding"))
    assert proxy.soc.events[0].stage == SOCStage.GRAPH_POISONED


async def test_trap(stack):
    proxy, client, hits, _ = stack
    proxy.deception.action = DeceptionAction.SERVE_TRAP
    assert await (await client.get(DECOY_PATHS[0])).json() == {"status": "trapped"}
    assert not hits
    assert proxy.soc.events[0].stage == SOCStage.TRAP_HIT


@pytest.mark.parametrize("disconnect", [False, True])
async def test_stream_isolation(stack, disconnect):
    proxy, client, _, _ = stack
    slow = DeceptionPlan(DeceptionAction.TARPIT, chunks=(b"a", b"b", b"c"), chunk_delay_sec=0.2)
    normal = DeceptionPlan(DeceptionAction.PASSTHROUGH)
    proxy.deception.plan_response = lambda obs, *_: slow if obs.is_decoy_path else normal
    path = DECOY_PATHS[0]
    start = time.monotonic()
    response = await client.get(path)
    assert await response.content.readexactly(1) == b"a"
    assert proxy.get_stats()["tarpit_active"] == 1
    if disconnect:
        response.close()
    else:
        async with asyncio.timeout(0.3):
            assert await (await client.get(path)).read() == b"abc"
            assert "Juice Shop" in await (await client.get("/")).text()
        assert proxy.get_stats()["tarpit_rejected_overflow"] == 1
        assert await response.content.read() == b"bc"
        assert time.monotonic() - start >= 0.39
    async with asyncio.timeout(1):
        while proxy.get_stats()["tarpit_active"]:
            await asyncio.sleep(0.01)
    assert proxy.get_stats()["tarpit_total_seconds"] > 0
    assert proxy.soc.events[0].stage == SOCStage.TARPIT_ENGAGED


async def test_upstream_down(stack):
    proxy, client, _, upstream = stack
    await upstream.close()
    response = await client.get("/")
    assert response.status == 502 and await response.json() == {"error": "Bad Gateway"}
    assert proxy.get_stats()["upstream_errors"] == 1


async def test_limit(stack):
    proxy, client, hits, _ = stack
    assert (await client.post("/", data=b"x" * (2**21 + 1))).status == 413
    assert not hits and not proxy.detector.observations
    response = await client.post("/size", data=b"x" * (2**21))
    assert await response.json() == proxy.detector.observations[0].body_size == 2**21


async def test_lifecycle(stack):
    proxy, _, _, _ = stack
    await proxy.start()
    try:
        async with ClientSession() as client:
            async with client.get(f"http://127.0.0.1:{proxy.bound_port}/") as response:
                assert "Juice Shop" in await response.text()
    finally:
        await proxy.stop()
    assert proxy.bound_port == 0


@pytest.mark.parametrize("ua,family", [
    ("curl/8", "curl"), ("Go-http-client/1.1", "go"), ("python-requests", "python"),
    ("Mozilla/5.0", "browser"), ("sqlmap", "scanner"), ("unknown", "other"),
])
def test_sanitized_observation(ua, family):
    request = make_mocked_request("POST", "/rest/admin/config?q=hidden&q=again&n=9", headers={
        "X-Forwarded-For": " 192.0.2.1 , 192.0.2.2", "User-Agent": ua,
        "Authorization": "Bearer eyJhbGciOiJub25lIn0.payload.signature", "Cookie": "session=private",
        "X-Input": "..%2Ffile",
    })
    body = b"body-secret UNION SELECT"
    obs = build_observation(request, body, ("id",), now_ms=0)
    assert obs.source_ip == "192.0.2.1" and obs.session_id == sha256(b"192.0.2.1").hexdigest()[:16]
    assert obs.ua_family == family and obs.has_auth_header
    assert obs.timestamp_ms == 0 and obs.body_size == len(body)
    assert obs.query_keys == ("q", "n") and obs.path_family == "/rest/admin"
    assert obs.detected_canary_ids == ("id",)
    assert obs.probe_indicators == ("sqli_syntax", "jwt_alg_none", "path_traversal", "sensitive_recon_path")
    assert all(value not in repr(obs) for value in ("signature", "hidden", "again", "private", "body-secret"))


@pytest.mark.parametrize("path,family", [
    ("/", "/"), ("/ftp/foo", "/ftp"), ("/encryptionkeys/jwt.pub", "/encryptionkeys"),
    ("/api/Users/1", "/api/Users"), ("/assets/foo.svg", "/static"), ("/robots.txt", "/robots.txt"),
    ("/main.123.js", "/main.123.js"), (DECOY_PATHS[-1] + "/x.css", DECOY_PATHS[-1]),
    ("/decoy/foo/bar", "/decoy/foo"),
])
def test_route(path, family):
    request = make_mocked_request("GET", path, headers={"X-Forwarded-For": " , 192.0.2.2"})
    assert extract_source_ip(request) == (request.remote or "0.0.0.0")
    obs = build_observation(request, b"", ())
    assert obs.path_family == family
    assert obs.is_static_asset == (family == "/static")
    assert obs.is_decoy_path == (family in DECOY_PATHS or family.startswith("/decoy/"))
    assert obs.is_js_bundle == (path in {"/robots.txt", "/main.123.js"})



def test_query_indicators():
    request = make_mocked_request("GET", "/search?q=UNION+SELECT&file=%2e%2e%2fhidden")
    obs = build_observation(request, b"", ())
    assert obs.probe_indicators == ("sqli_syntax", "path_traversal")
    assert obs.query_keys == ("q", "file")
    assert "hidden" not in repr(obs)
