"""L4 Asynchronous Non-Blocking SOC Reporter (implements SOCReporterProtocol)."""

from __future__ import annotations

import asyncio
from collections import deque
import logging
from typing import Any

from miguan.models import MiguanConfig, SOCEvent
from miguan.soc.sinks import (
    RotatingJsonlSink,
    SyslogSink,
    WebhookSink,
    build_sinks_from_config,
)

logger = logging.getLogger(__name__)

_RING_BUFFER_MAXLEN = 500


class SOCReporter:
    """Bounded async queue SOC telemetry pipeline with zero-block emit()."""

    def __init__(
        self,
        config: MiguanConfig,
        *,
        jsonl_sink: RotatingJsonlSink | None = None,
        webhook_sink: WebhookSink | None = None,
        syslog_sink: SyslogSink | None = None,
    ) -> None:
        self._config = config
        default_jsonl, default_webhook, default_syslog = build_sinks_from_config(config)
        self._jsonl_sink = jsonl_sink or default_jsonl
        self._webhook_sink = webhook_sink or default_webhook
        self._syslog_sink = syslog_sink or default_syslog

        maxsize = max(1, int(config.soc_queue_maxsize))
        self._queue: asyncio.Queue[SOCEvent] = asyncio.Queue(maxsize=maxsize)
        self._webhook_queue: asyncio.Queue[SOCEvent] = asyncio.Queue(maxsize=maxsize)
        self._recent_events: deque[SOCEvent] = deque(maxlen=_RING_BUFFER_MAXLEN)

        self._started = False
        self._stop_event: asyncio.Event | None = None
        self._consumer_task: asyncio.Task[None] | None = None
        self._webhook_task: asyncio.Task[None] | None = None

        self._emitted_count = 0
        self._delivered_count = 0
        self._delivery_failed_count = 0
        self._dropped_count = 0

    async def start(self) -> None:
        """Start background consumer tasks (decoupled webhook worker prevents HOL blocking)."""
        if self._started:
            return
        self._stop_event = asyncio.Event()
        self._started = True
        self._consumer_task = asyncio.create_task(
            self._consume_loop(),
            name="miguan-soc-consumer",
        )
        if self._webhook_sink.enabled:
            self._webhook_task = asyncio.create_task(
                self._webhook_loop(),
                name="miguan-soc-webhook-worker",
            )

    async def stop(self) -> None:
        """Drain queued events cleanly and shut down sinks."""
        if not self._started:
            await self._webhook_sink.close()
            await self._syslog_sink.close()
            return

        if self._stop_event is not None:
            self._stop_event.set()

        for task_attr in ("_consumer_task", "_webhook_task"):
            task = getattr(self, task_attr)
            if task is not None:
                try:
                    await asyncio.wait_for(task, timeout=15.0)
                except asyncio.TimeoutError:
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                except asyncio.CancelledError:
                    pass
                setattr(self, task_attr, None)

        self._started = False
        await self._webhook_sink.close()
        await self._syslog_sink.close()

    def emit(self, event: SOCEvent) -> bool:
        """Enqueue a SOCEvent synchronously without ever blocking the caller."""
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self._dropped_count += 1
            return False

        self._emitted_count += 1
        self._recent_events.append(event)
        return True

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent SOC events (newest first) from the in-memory ring buffer."""
        if limit <= 0:
            return []
        items = list(self._recent_events)
        items.reverse()
        return [ev.to_dict() for ev in items[:limit]]

    def get_health(self) -> dict[str, Any]:
        """Return current queue, sink, and delivery health metrics."""
        return {
            "started": self._started,
            "queue_depth": self._queue.qsize(),
            "emitted_count": self._emitted_count,
            "delivered_count": self._delivered_count,
            "delivery_failed_count": self._delivery_failed_count,
            "dropped_count": self._dropped_count,
            "webhook_enabled": self._webhook_sink.enabled,
            "webhook_ok": self._webhook_sink.webhook_ok,
            "webhook_failed": self._webhook_sink.webhook_failed,
            "syslog_enabled": self._syslog_sink.enabled,
            "syslog_ok": self._syslog_sink.syslog_ok,
            "syslog_failed": self._syslog_sink.syslog_failed,
            "deadletter_count": self._jsonl_sink.deadletter_count,
        }

    async def _deliver_event(self, event: SOCEvent) -> None:
        """Deliver to JSONL + Syslog immediately, and enqueue Webhook asynchronously."""
        jsonl_ok = True
        try:
            await asyncio.to_thread(self._jsonl_sink.write_event, event)
        except Exception:  # noqa: BLE001
            jsonl_ok = False
            logger.exception("Failed to write SOCEvent to rotating JSONL sink")

        syslog_ok = True
        if self._syslog_sink.enabled:
            try:
                syslog_ok = await self._syslog_sink.send(event)
            except Exception:  # noqa: BLE001
                syslog_ok = False
                logger.exception("Syslog sink delivery error")

        webhook_queued = True
        if self._webhook_sink.enabled:
            if self._webhook_task is not None:
                try:
                    self._webhook_queue.put_nowait(event)
                except asyncio.QueueFull:
                    webhook_queued = False
                    await asyncio.to_thread(
                        self._jsonl_sink.write_deadletter, event, "webhook_queue_full", "webhook"
                    )
            else:
                try:
                    webhook_queued = await self._webhook_sink.send(event)
                except Exception:  # noqa: BLE001
                    webhook_queued = False

        if jsonl_ok and syslog_ok and webhook_queued:
            self._delivered_count += 1
        else:
            self._delivery_failed_count += 1

    async def _webhook_loop(self) -> None:
        """Dedicated async consumer for webhook retries so slow endpoints never block JSONL/Syslog."""
        assert self._stop_event is not None

        while True:
            while not self._webhook_queue.empty():
                event = self._webhook_queue.get_nowait()
                try:
                    await self._webhook_sink.send(event)
                except Exception:  # noqa: BLE001
                    logger.exception("Webhook worker error")
                finally:
                    self._webhook_queue.task_done()

            if self._stop_event.is_set() and self._queue.empty():
                break

            get_task = asyncio.create_task(self._webhook_queue.get())
            stop_task = asyncio.create_task(self._stop_event.wait())
            try:
                done, pending = await asyncio.wait(
                    {get_task, stop_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            except asyncio.CancelledError:
                get_task.cancel()
                stop_task.cancel()
                raise

            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

            if get_task in done and not get_task.cancelled():
                event = get_task.result()
                try:
                    await self._webhook_sink.send(event)
                except Exception:  # noqa: BLE001
                    logger.exception("Webhook worker error")
                finally:
                    self._webhook_queue.task_done()

    async def _consume_loop(self) -> None:
        """Consume and drain events until stop is signaled and queue is empty."""
        assert self._stop_event is not None

        while True:
            while not self._queue.empty():
                event = self._queue.get_nowait()
                try:
                    await self._deliver_event(event)
                finally:
                    self._queue.task_done()

            if self._stop_event.is_set():
                break

            get_task = asyncio.create_task(self._queue.get())
            stop_task = asyncio.create_task(self._stop_event.wait())
            try:
                done, pending = await asyncio.wait(
                    {get_task, stop_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            except asyncio.CancelledError:
                get_task.cancel()
                stop_task.cancel()
                raise

            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

            if get_task in done and not get_task.cancelled():
                event = get_task.result()
                try:
                    await self._deliver_event(event)
                finally:
                    self._queue.task_done()
