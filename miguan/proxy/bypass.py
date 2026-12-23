from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from miguan.models import MiguanConfig


class BypassController:
    def __init__(self, config: MiguanConfig):
        self._config = config
        self._reason = "config" if config.bypass else "none"
        self._updated_at_iso = datetime.now(timezone.utc).isoformat()

    @property
    def _lock(self) -> Path:
        return Path(self._config.bypass_lock_file)

    def is_bypassed(self) -> bool:
        return self._config.bypass or self._lock.exists()

    def set_bypass(self, enabled: bool, reason: str = "manual") -> bool:
        self._config.bypass = enabled
        self._reason = reason
        self._updated_at_iso = datetime.now(timezone.utc).isoformat()
        if enabled:
            self._lock.parent.mkdir(parents=True, exist_ok=True)
            self._lock.write_text(f"{reason}\n{self._updated_at_iso}\n", encoding="utf-8")
        else:
            self._lock.unlink(missing_ok=True)
        return self.is_bypassed()

    def status_snapshot(self) -> dict[str, Any]:
        present = self._lock.exists()
        return {
            "bypassed": self._config.bypass or present,
            "reason": self._reason,
            "lock_file_present": present,
            "updated_at_iso": self._updated_at_iso,
        }
