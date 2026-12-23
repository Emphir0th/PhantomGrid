"""SOC telemetry sinks: Rotating JSONL, Async Webhook with retry/DLQ, and Syslog UDP/TCP."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import socket
import threading
from typing import Callable

import aiohttp

from miguan.models import MiguanConfig, SOCEvent
from miguan.soc.formatters import format_json_line, format_syslog_rfc5424

logger = logging.getLogger(__name__)


class RotatingJsonlSink:
    """Size-rotating JSONL file sink with dead-letter queue support."""

    def __init__(
        self,
        data_dir: str | Path,
        max_bytes: int = 16777216,
        backups: int = 5,
    ) -> None:
        self._logs_dir = Path(data_dir) / "logs"
        self._logs_dir.mkdir(parents=True, exist_ok=True)
        self._events_path = self._logs_dir / "soc_events.jsonl"
        self._deadletter_path = self._logs_dir / "soc_deadletter.jsonl"
        self._max_bytes = max(1, int(max_bytes))
        self._backups = max(0, int(backups))
        self._lock = threading.Lock()
        self._deadletter_count = 0

    @property
    def events_path(self) -> Path:
        return self._events_path

    @property
    def deadletter_path(self) -> Path:
        return self._deadletter_path

    @property
    def deadletter_count(self) -> int:
        with self._lock:
            return self._deadletter_count

    def _rotate_file_locked(self, target: Path) -> None:
        if self._backups <= 0:
            if target.exists():
                target.unlink()
            return

        oldest = Path(f"{target}.{self._backups}")
        if oldest.exists():
            oldest.unlink()

        for idx in range(self._backups, 1, -1):
            src = Path(f"{target}.{idx - 1}")
            dst = Path(f"{target}.{idx}")
            if src.exists():
                src.replace(dst)

        if target.exists():
            target.replace(Path(f"{target}.1"))

    def write_event(self, event: SOCEvent) -> None:
        """Append event as a single JSON line, rotating if size limit would be exceeded."""
        line = format_json_line(event) + "\n"
        line_bytes = line.encode("utf-8")
        with self._lock:
            if self._events_path.exists():
                current_size = self._events_path.stat().st_size
                if current_size > 0 and current_size + len(line_bytes) > self._max_bytes:
                    self._rotate_file_locked(self._events_path)
            with self._events_path.open("ab") as fp:
                fp.write(line_bytes)

    def write_deadletter(
        self,
        event: SOCEvent,
        error: str,
        sink_name: str = "webhook",
    ) -> None:
        """Write a failed delivery record to the rotating dead-letter JSONL file."""
        payload = {
            "failed_at_iso": datetime.now(timezone.utc).isoformat(),
            "sink": sink_name,
            "error": error,
            "event": event.to_dict(),
        }
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"
        line_bytes = line.encode("utf-8")
        with self._lock:
            if self._deadletter_path.exists():
                current_size = self._deadletter_path.stat().st_size
                if current_size > 0 and current_size + len(line_bytes) > self._max_bytes:
                    self._rotate_file_locked(self._deadletter_path)
            with self._deadletter_path.open("ab") as fp:
                fp.write(line_bytes)
            self._deadletter_count += 1


class WebhookSink:
    """Async HTTP POST webhook sink with Bearer auth, timeout, and exponential backoff."""

    def __init__(
        self,
        url: str,
        token: str = "",
        timeout_seconds: float = 3.0,
        max_retries: int = 3,
        base_backoff_seconds: float = 0.2,
        deadletter_fn: Callable[[SOCEvent, str, str], None] | None = None,
    ) -> None:
        self._url = url.strip()
        self._token = token.strip()
        self._timeout_seconds = max(0.1, float(timeout_seconds))
        self._max_retries = max(0, int(max_retries))
        self._base_backoff_seconds = max(0.01, float(base_backoff_seconds))
        self._deadletter_fn = deadletter_fn
        self._session: aiohttp.ClientSession | None = None
        self.webhook_ok = 0
        self.webhook_failed = 0

    @property
    def enabled(self) -> bool:
        return bool(self._url)

    def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
            self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def send(self, event: SOCEvent) -> bool:
        """Deliver event to webhook endpoint; never raises unhandled exceptions."""
        if not self.enabled:
            return True

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        payload = event.to_dict()
        last_error = "unknown_error"

        for attempt in range(self._max_retries + 1):
            try:
                session = self._ensure_session()
                async with session.post(self._url, json=payload, headers=headers) as resp:
                    if 200 <= resp.status < 300:
                        self.webhook_ok += 1
                        return True
                    last_error = f"http_{resp.status}"
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                last_error = "timeout"
            except aiohttp.ClientError as exc:
                last_error = f"client_error:{type(exc).__name__}"
            except Exception as exc:  # noqa: BLE001
                last_error = f"unexpected:{type(exc).__name__}"

            if attempt < self._max_retries:
                backoff = self._base_backoff_seconds * (2**attempt)
                await asyncio.sleep(backoff)

        self.webhook_failed += 1
        if self._deadletter_fn is not None:
            try:
                self._deadletter_fn(event, last_error, "webhook")
            except Exception:  # noqa: BLE001
                logger.exception("Failed to write webhook event to dead-letter file")
        return False


class SyslogSink:
    """Syslog RFC5424 CEF sink supporting non-blocking UDP and reconnecting TCP."""

    def __init__(
        self,
        host: str,
        port: int = 5140,
        protocol: str = "udp",
        timeout_seconds: float = 2.0,
    ) -> None:
        self._host = host.strip()
        self._port = int(port)
        proto = protocol.strip().lower()
        self._protocol = proto if proto in {"udp", "tcp"} else "udp"
        self._timeout_seconds = max(0.1, float(timeout_seconds))
        self._udp_sock: socket.socket | None = None
        self._tcp_reader: asyncio.StreamReader | None = None
        self._tcp_writer: asyncio.StreamWriter | None = None
        self._tcp_lock = asyncio.Lock()
        self.syslog_ok = 0
        self.syslog_failed = 0

    @property
    def enabled(self) -> bool:
        return bool(self._host) and self._port > 0

    def _ensure_udp_socket(self) -> socket.socket:
        if self._udp_sock is None:
            family = socket.AF_INET6 if ":" in self._host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            self._udp_sock = sock
        return self._udp_sock

    async def _close_tcp_locked(self) -> None:
        if self._tcp_writer is not None:
            try:
                self._tcp_writer.close()
                await asyncio.wait_for(self._tcp_writer.wait_closed(), timeout=0.5)
            except Exception:  # noqa: BLE001
                pass
        self._tcp_reader = None
        self._tcp_writer = None

    async def _send_tcp(self, frame: bytes) -> bool:
        async with self._tcp_lock:
            payload = frame + b"\n"
            for attempt in range(2):
                try:
                    if self._tcp_writer is None or self._tcp_writer.is_closing():
                        self._tcp_reader, self._tcp_writer = await asyncio.wait_for(
                            asyncio.open_connection(self._host, self._port),
                            timeout=self._timeout_seconds,
                        )
                    assert self._tcp_writer is not None
                    self._tcp_writer.write(payload)
                    await asyncio.wait_for(
                        self._tcp_writer.drain(),
                        timeout=self._timeout_seconds,
                    )
                    return True
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001
                    await self._close_tcp_locked()
                    if attempt == 1:
                        return False
            return False

    def _send_udp(self, frame: bytes) -> bool:
        try:
            sock = self._ensure_udp_socket()
            sock.sendto(frame, (self._host, self._port))
            return True
        except Exception:  # noqa: BLE001
            return False

    async def send(self, event: SOCEvent) -> bool:
        """Send event as RFC5424 CEF syslog frame; never raises unhandled exceptions."""
        if not self.enabled:
            return True

        try:
            frame = format_syslog_rfc5424(event)
            if self._protocol == "tcp":
                ok = await self._send_tcp(frame)
            else:
                ok = self._send_udp(frame)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            ok = False

        if ok:
            self.syslog_ok += 1
        else:
            self.syslog_failed += 1
        return ok

    async def close(self) -> None:
        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except Exception:  # noqa: BLE001
                pass
            self._udp_sock = None
        async with self._tcp_lock:
            await self._close_tcp_locked()


def build_sinks_from_config(
    config: MiguanConfig,
) -> tuple[RotatingJsonlSink, WebhookSink, SyslogSink]:
    """Construct the three L4 telemetry sinks from MiguanConfig."""
    jsonl_sink = RotatingJsonlSink(
        data_dir=config.data_dir,
        max_bytes=config.soc_log_max_bytes,
        backups=config.soc_log_backups,
    )
    webhook_sink = WebhookSink(
        url=config.soc_webhook_url,
        token=config.soc_webhook_token,
        timeout_seconds=config.soc_webhook_timeout_seconds,
        max_retries=config.soc_webhook_max_retries,
        deadletter_fn=jsonl_sink.write_deadletter,
    )
    syslog_sink = SyslogSink(
        host=config.soc_syslog_host,
        port=config.soc_syslog_port,
        protocol=config.soc_syslog_protocol,
    )
    return jsonl_sink, webhook_sink, syslog_sink
