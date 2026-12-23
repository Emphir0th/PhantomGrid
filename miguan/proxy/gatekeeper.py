import asyncio
from typing import Any

from miguan.models import MiguanConfig


class _Slots(asyncio.Semaphore):
    def try_acquire(self) -> bool:
        # asyncio has no acquire_nowait. Only this event loop reserves slots,
        # and there are no queued waiters or suspension points here.
        if self.locked():
            return False
        self._value -= 1
        return True


class Gatekeeper:
    def __init__(self, config: MiguanConfig):
        self._requests = asyncio.Semaphore(config.max_concurrent_requests)
        self._slots = _Slots(config.max_tarpit_slots)
        self.total_requests = 0
        self.bypassed_requests = 0
        self.tarpit_active = 0
        self.tarpit_rejected_overflow = 0
        self.upstream_errors = 0
        self.tarpit_total_seconds = 0.0

    def acquire_request(self) -> asyncio.Semaphore:
        return self._requests

    def try_acquire_tarpit_slot(self) -> bool:
        if not self._slots.try_acquire():
            self.tarpit_rejected_overflow += 1
            return False
        self.tarpit_active += 1
        return True

    def release_tarpit_slot(self) -> None:
        if self.tarpit_active == 0:
            raise RuntimeError("No active tarpit slot")
        self.tarpit_active -= 1
        self._slots.release()

    def get_stats(self) -> dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "bypassed_requests": self.bypassed_requests,
            "tarpit_active": self.tarpit_active,
            "tarpit_rejected_overflow": self.tarpit_rejected_overflow,
            "upstream_errors": self.upstream_errors,
            "tarpit_total_seconds": self.tarpit_total_seconds,
        }
