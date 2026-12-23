import asyncio
import time
from collections.abc import AsyncIterator
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout, DummyCookieJar, StreamReader, web
from multidict import CIMultiDict, CIMultiDictProxy
from yarl import URL

from miguan.interfaces import DeceptionProtocol, DetectorProtocol, SOCReporterProtocol
from miguan.models import (
    DeceptionAction, DeceptionPlan, DeploymentMode, DetectionDecision, MiguanConfig,
    RequestObservation, RunMode, SOCEvent, SOCStage, ThreatLevel,
)
from .bypass import BypassController
from .gatekeeper import Gatekeeper
from .standalone import POISONABLE, local_response
from .session import build_observation, compute_session_id, extract_source_ip

_CLIENT = web.AppKey("upstream", ClientSession)
_LIMIT = 2 * 1024 * 1024
_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "content-length",
}


_POISON_MAX_BYTES = 8 * 1024 * 1024
_STREAM_CHUNK_SIZE = 65536
_STREAM_WRITE_TIMEOUT = 10.0


def _headers(source: CIMultiDictProxy[str], *exclude: str) -> CIMultiDict[str]:
    skip = _HOP.union(exclude)
    for value in source.getall("Connection", []):
        skip.update(name.strip().lower() for name in value.split(","))
    return CIMultiDict((k, v) for k, v in source.items() if k.lower() not in skip)


async def _client_context(app: web.Application) -> AsyncIterator[None]:
    async with ClientSession(
        cookie_jar=DummyCookieJar(), auto_decompress=False, timeout=ClientTimeout(total=30, connect=5),
        skip_auto_headers={"Accept-Encoding", "User-Agent", "Content-Type", "Accept"},
    ) as client:
        app[_CLIENT] = client
        yield


class MiguanProxyServer:
    def __init__(
        self, config: MiguanConfig, bypass: BypassController, detector: DetectorProtocol,
        deception: DeceptionProtocol, soc: SOCReporterProtocol, gatekeeper: Gatekeeper | None = None,
    ):
        self.config = config
        self.bypass = bypass
        self.detector = detector
        self.deception = deception
        self.soc = soc
        self.gatekeeper = gatekeeper or Gatekeeper(config)
        self._runner: web.AppRunner | None = None

    def create_app(self) -> web.Application:
        app = web.Application(client_max_size=_LIMIT, handler_args={"auto_decompress": False})
        if self.config.deployment_mode == DeploymentMode.INLINE:
            app.cleanup_ctx.append(_client_context)
        app.router.add_route("*", "/{tail:.*}", self._handle)
        return app

    async def start(self) -> None:
        if self._runner:
            return
        runner = web.AppRunner(self.create_app(), handler_cancellation=True, access_log=None)
        await runner.setup()
        try:
            await web.TCPSite(runner, self.config.listen_host, self.config.listen_port).start()
        except BaseException:
            await runner.cleanup()
            raise
        self._runner = runner

    async def stop(self) -> None:
        if self._runner:
            await self._runner.cleanup()
            self._runner = None

    @property
    def bound_port(self) -> int:
        return self._runner.addresses[0][1] if self._runner else 0

    def get_stats(self) -> dict[str, Any]:
        return self.gatekeeper.get_stats()

    def _emit(
        self, obs: RequestObservation, decision: DetectionDecision, stage: SOCStage,
        action: DeceptionAction = DeceptionAction.PASSTHROUGH, canary: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        severity = "HIGH" if decision.level >= ThreatLevel.CONFIRMED_AGENT else "MEDIUM"
        technique = "T1595"
        if stage == SOCStage.CANARY_REUSED:
            severity, technique = "CRITICAL", "T1078"
        elif stage in (SOCStage.TRAP_HIT, SOCStage.TARPIT_ENGAGED):
            technique = "T1190"
        # Reporter.emit is the synchronous enqueue operation. L4 owns delivery.
        self.soc.emit(SOCEvent(
            stage=stage, severity=severity, mitre_technique=technique,
            session_id=obs.session_id, source_ip=obs.source_ip, threat_level=decision.level,
            score=decision.score, method=obs.method, path_family=obs.path_family,
            countermeasure=action.value, canary_id=canary, details=details or {},
        ))

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        local = self.config.deployment_mode != DeploymentMode.INLINE
        gate = self.gatekeeper
        gate.total_requests += 1
        async with gate.acquire_request():
            if self.bypass.is_bypassed():
                gate.bypassed_requests += 1
                if local:
                    return web.json_response({"status": "bypassed",
                                              "deployment_mode": self.config.deployment_mode}, status=503)
                return await self._forward(request, request.content if request.can_read_body else None)

            body = await request.read()
            ids = self.deception.scan_for_canaries(
                list(request.headers.items()), request.query_string, body,
                compute_session_id(extract_source_ip(request, self.config.trusted_proxies)), request.path,
            )
            obs = build_observation(
                request, body, ids, trusted_proxies=self.config.trusted_proxies,
                spa_bootstrap_allowlist=self.config.spa_bootstrap_allowlist,
            )
            decision = self.detector.evaluate(obs)
            if ids:
                self._emit(obs, decision, SOCStage.CANARY_REUSED, canary=ids[0])
            if (
                decision.newly_escalated
                and decision.previous_level == ThreatLevel.NORMAL
                and decision.level >= ThreatLevel.SUSPICIOUS
                and not ids
            ):
                self._emit(obs, decision, SOCStage.RECON_DETECTED)

            if self.config.mode != RunMode.FULL:
                if local:
                    return local_response(obs.method, obs.path, self.config.honeypot_persona)
                return await self._forward(request, body)
            plan = self.deception.plan_response(obs, decision, request.query_string, body)
            if local and plan.action in (DeceptionAction.PASSTHROUGH, DeceptionAction.POISON_JS):
                response = local_response(obs.method, obs.path, self.config.honeypot_persona)
                poison = plan.action == DeceptionAction.POISON_JS or (
                    self.config.deployment_mode == DeploymentMode.STANDALONE
                    and decision.level >= ThreatLevel.SUSPICIOUS
                )
                if poison and obs.method == "GET" and obs.path in POISONABLE:
                    original = response.body
                    assert isinstance(original, bytes)
                    payload = self.deception.poison_payload(
                        obs.path, response.content_type, original, obs.session_id,
                    )
                    if payload != original:
                        response.body = payload
                        response.headers["Cache-Control"] = "private, no-store"
                        self._emit(obs, decision, SOCStage.GRAPH_POISONED, DeceptionAction.POISON_JS)
                return response
            if plan.action == DeceptionAction.PASSTHROUGH:
                return await self._forward(request, body)
            if plan.action == DeceptionAction.POISON_JS:
                return await self._forward(request, body, obs, decision)

            tarpit = plan.action == DeceptionAction.TARPIT
            if not tarpit:
                self._emit(obs, decision, SOCStage.TRAP_HIT, plan.action, plan.canary_id)
                return web.Response(status=plan.status_code, headers=plan.headers, body=b"".join(plan.chunks))

            details = {"is_decoy_hit": True, "trap_id": plan.trap_id} if obs.is_decoy_path else {}
            self._emit(obs, decision, SOCStage.TARPIT_ENGAGED, plan.action, plan.canary_id, details)
            if not gate.try_acquire_tarpit_slot():
                return web.Response(status=plan.status_code, headers=plan.headers, body=b"".join(plan.chunks))

        # Slow streams own only a tarpit slot, even during prepare and write_eof.
        return await self._stream(request, plan)

    async def _stream(self, request: web.Request, plan: DeceptionPlan) -> web.StreamResponse:
        started = time.monotonic()
        try:
            response = web.StreamResponse(status=plan.status_code, headers=plan.headers)
            try:
                await asyncio.wait_for(response.prepare(request), timeout=_STREAM_WRITE_TIMEOUT)
                for index, chunk in enumerate(plan.chunks):
                    if index:
                        await asyncio.sleep(plan.chunk_delay_sec)
                    await asyncio.wait_for(response.write(chunk), timeout=_STREAM_WRITE_TIMEOUT)
                await asyncio.wait_for(response.write_eof(), timeout=_STREAM_WRITE_TIMEOUT)
            except (ConnectionError, asyncio.TimeoutError):
                response.force_close()
            return response
        finally:
            self.gatekeeper.tarpit_total_seconds += time.monotonic() - started
            self.gatekeeper.release_tarpit_slot()

    async def _forward(
        self, request: web.Request, body: bytes | StreamReader | None,
        obs: RequestObservation | None = None, decision: DetectionDecision | None = None,
    ) -> web.StreamResponse:
        poison = obs is not None and request.method.upper() == "GET"
        exclude = ("host", "expect", "if-none-match", "if-modified-since") if poison else ("host", "expect")
        headers = _headers(request.headers, *exclude)
        if poison:
            headers["Accept-Encoding"] = "identity"
        url = URL(self.config.upstream_url.rstrip("/") + request.rel_url.raw_path_qs, encoded=True)
        try:
            async with request.app[_CLIENT].request(
                request.method, url, headers=headers, data=body or None,
                allow_redirects=False, auto_decompress=poison,
            ) as upstream:
                status = upstream.status
                result = _headers(upstream.headers)
                if poison and status == 200:
                    buf = bytearray()
                    too_large = False
                    async for chunk in upstream.content.iter_chunked(_STREAM_CHUNK_SIZE):
                        if len(buf) + len(chunk) > _POISON_MAX_BYTES:
                            too_large = True
                            break
                        buf.extend(chunk)
                    if not too_large and obs is not None and decision is not None:
                        original = bytes(buf)
                        payload = self.deception.poison_payload(
                            request.path, result.get("Content-Type", ""), original, obs.session_id,
                        )
                        if payload != original:
                            for key in (
                                "Content-Encoding", "ETag", "Last-Modified", "Expires",
                                "Cache-Control", "Digest", "Content-Digest", "Content-MD5",
                            ):
                                result.popall(key, None)
                            result["Cache-Control"] = "private, no-store"
                            self._emit(obs, decision, SOCStage.GRAPH_POISONED, DeceptionAction.POISON_JS)
                        else:
                            result.popall("Content-Encoding", None)
                        return web.Response(status=status, headers=result, body=payload)
                    # Fallback to streaming remainder if oversized
                    stream_resp = web.StreamResponse(status=status, headers=result)
                    await stream_resp.prepare(request)
                    if buf:
                        await stream_resp.write(bytes(buf))
                    async for chunk in upstream.content.iter_chunked(_STREAM_CHUNK_SIZE):
                        await stream_resp.write(chunk)
                    await stream_resp.write_eof()
                    return stream_resp

                # Pure streaming passthrough / bypass (bounded memory)
                if "Content-Length" in upstream.headers and "Transfer-Encoding" not in upstream.headers:
                    result["Content-Length"] = upstream.headers["Content-Length"]
                stream_resp = web.StreamResponse(status=status, headers=result)
                await stream_resp.prepare(request)
                async for chunk in upstream.content.iter_chunked(_STREAM_CHUNK_SIZE):
                    await stream_resp.write(chunk)
                await stream_resp.write_eof()
                return stream_resp
        except (ClientError, asyncio.TimeoutError, OSError):
            self.gatekeeper.upstream_errors += 1
            return web.json_response({"error": "Bad Gateway"}, status=502)
