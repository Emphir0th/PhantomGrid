"""Configuration loader with JSON defaults + environment variable overrides."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from miguan.models import DeploymentMode, MiguanConfig, RunMode


def _parse_bool(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(dotenv_path: Path) -> None:
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def load_config(
    config_path: str | Path | None = None,
    dotenv_path: str | Path | None = None,
) -> MiguanConfig:
    """Load MiguanConfig from JSON file and override with MIGUAN_* env vars."""
    if dotenv_path is not None:
        _load_dotenv(Path(dotenv_path))
    else:
        _load_dotenv(Path.cwd() / ".env")

    raw: dict[str, Any] = {}
    if config_path is not None:
        p = Path(config_path)
        if p.is_file():
            raw = json.loads(p.read_text(encoding="utf-8"))
    else:
        default_p = Path.cwd() / "config.default.json"
        if default_p.is_file():
            raw = json.loads(default_p.read_text(encoding="utf-8"))

    if "mode" in raw and isinstance(raw["mode"], str):
        raw["mode"] = RunMode(raw["mode"].lower())

    raw["deployment_mode"] = DeploymentMode(
        os.getenv("MIGUAN_DEPLOYMENT_MODE", raw.get("deployment_mode", "inline")).strip().lower()
    )
    for key in ("trusted_proxies", "spa_bootstrap_allowlist"):
        override = os.getenv(f"MIGUAN_{key.upper()}")
        if override is not None:
            raw[key] = override.split(",")
        if key in raw:
            values = raw[key]
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError(f"{key} must be a list of strings")
            raw[key] = [v.strip() for v in values if v.strip()]

    cfg = MiguanConfig(**raw)

    env_str = {
        "MIGUAN_HONEYPOT_PERSONA": "honeypot_persona",
        "MIGUAN_LISTEN_HOST": "listen_host",
        "MIGUAN_UPSTREAM_URL": "upstream_url",
        "MIGUAN_ADMIN_HOST": "admin_host",
        "MIGUAN_CANARY_SECRET": "canary_secret",
        "MIGUAN_SOC_WEBHOOK_URL": "soc_webhook_url",
        "MIGUAN_SOC_WEBHOOK_TOKEN": "soc_webhook_token",
        "MIGUAN_SOC_SYSLOG_HOST": "soc_syslog_host",
        "MIGUAN_SOC_SYSLOG_PROTOCOL": "soc_syslog_protocol",
        "MIGUAN_DATA_DIR": "data_dir",
        "MIGUAN_BYPASS_LOCK_FILE": "bypass_lock_file",
    }
    for env_key, attr in env_str.items():
        if os.environ.get(env_key):
            setattr(cfg, attr, os.environ[env_key].strip())

    env_int = {
        "MIGUAN_LISTEN_PORT": "listen_port",
        "MIGUAN_ADMIN_PORT": "admin_port",
        "MIGUAN_SOC_SYSLOG_PORT": "soc_syslog_port",
        "MIGUAN_MAX_CONCURRENT_REQUESTS": "max_concurrent_requests",
        "MIGUAN_MAX_TARPIT_SLOTS": "max_tarpit_slots",
    }
    for env_key, attr in env_int.items():
        if os.environ.get(env_key):
            setattr(cfg, attr, int(os.environ[env_key]))

    if os.environ.get("MIGUAN_MODE"):
        cfg.mode = RunMode(os.environ["MIGUAN_MODE"].strip().lower())
    if os.environ.get("MIGUAN_BYPASS"):
        cfg.bypass = _parse_bool(os.environ["MIGUAN_BYPASS"])

    if not cfg.canary_secret:
        cfg.canary_secret = secrets.token_hex(32)

    return cfg
