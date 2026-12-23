"""Locked shared data models for MIGUAN (Phase 0 Contract).

DO NOT modify field names or enum values inside Worker branches.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4


class ThreatLevel(str, Enum):
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    CONFIRMED_AGENT = "CONFIRMED_AGENT"

    @property
    def rank(self) -> int:
        if self is ThreatLevel.NORMAL:
            return 0
        if self is ThreatLevel.SUSPICIOUS:
            return 1
        return 2

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, ThreatLevel):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, ThreatLevel):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, ThreatLevel):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, ThreatLevel):
            return NotImplemented
        return self.rank < other.rank


class DeceptionAction(str, Enum):
    PASSTHROUGH = "PASSTHROUGH"
    POISON_JS = "POISON_JS"
    SERVE_TRAP = "SERVE_TRAP"
    TARPIT = "TARPIT"


class SOCStage(str, Enum):
    RECON_DETECTED = "RECON_DETECTED"
    GRAPH_POISONED = "GRAPH_POISONED"
    TRAP_HIT = "TRAP_HIT"
    CANARY_REUSED = "CANARY_REUSED"
    TARPIT_ENGAGED = "TARPIT_ENGAGED"
    BYPASS_TOGGLED = "BYPASS_TOGGLED"


class DeploymentMode(str, Enum):
    INLINE = "inline"
    STANDALONE = "standalone"
    SIDECAR = "sidecar"


class RunMode(str, Enum):
    OBSERVE = "observe"
    DETECT = "detect"
    FULL = "full"


DECOY_PATHS: tuple[str, ...] = (
    "/api/v2/admin/db-export",
    "/rest/internal/jwt-signing-keys",
    "/api/debug/sql-console",
    "/rest/admin/backup-snapshot",
    "/api/v2/users/export-hashes",
    "/internal/config/vault-secrets",
    "/rest/auth/impersonate",
    "/api/graphql/internal",
    "/ftp/prod-db-dump.sql.bak",
    "/rest/metrics/heap-dump",
)

CANARY_PREFIX = "mg_cnry_"


@dataclass(frozen=True)
class RequestObservation:
    """Sanitized metadata extracted from an inbound HTTP request."""

    timestamp_ms: int
    session_id: str
    source_ip: str
    method: str
    path: str
    path_family: str
    query_keys: tuple[str, ...] = ()
    user_agent: str = ""
    ua_family: str = "other"
    is_static_asset: bool = False
    is_js_bundle: bool = False
    has_auth_header: bool = False
    body_size: int = 0
    probe_indicators: tuple[str, ...] = ()
    detected_canary_ids: tuple[str, ...] = ()
    is_decoy_path: bool = False
    is_spa_bootstrap: bool = False


@dataclass(frozen=True)
class DetectionDecision:
    """Output of L2 DetectionEngine for a single request."""

    session_id: str
    level: ThreatLevel
    score: int
    triggered_signals: tuple[str, ...] = ()
    newly_escalated: bool = False
    previous_level: ThreatLevel = ThreatLevel.NORMAL
    window_request_count: int = 0


@dataclass(frozen=True)
class DeceptionPlan:
    """Action plan produced by L3 DeceptionEngine and executed by L1 Proxy."""

    action: DeceptionAction
    trap_id: str | None = None
    status_code: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    chunks: tuple[bytes, ...] = ()
    chunk_delay_sec: float = 0.0
    canary_id: str | None = None
    estimated_bloat_bytes: int = 0


@dataclass(frozen=True)
class CanaryRecord:
    """Ledger entry for an issued MIGUAN canary token."""

    canary_id: str
    session_id: str
    source_ip: str
    trap_id: str
    issued_at_iso: str
    reuse_count: int = 0
    last_seen_iso: str | None = None
    last_seen_path: str | None = None


@dataclass(frozen=True)
class SOCEvent:
    """Standardized security alert event emitted to L4 SOCReporter."""

    stage: SOCStage
    severity: str
    mitre_technique: str
    session_id: str
    source_ip: str
    threat_level: ThreatLevel
    score: int
    method: str
    path_family: str
    countermeasure: str
    canary_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp_iso: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp_iso": self.timestamp_iso,
            "stage": self.stage.value,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "threat_level": self.threat_level.value,
            "score": self.score,
            "method": self.method,
            "path_family": self.path_family,
            "canary_id": self.canary_id,
            "countermeasure": self.countermeasure,
            "details": self.details,
        }


@dataclass
class MiguanConfig:
    """Typed runtime configuration loaded from JSON + environment variables."""

    listen_host: str = "0.0.0.0"
    listen_port: int = 3001
    upstream_url: str = "http://127.0.0.1:3000"
    admin_host: str = "127.0.0.1"
    admin_port: int = 3002
    mode: RunMode = RunMode.FULL
    bypass: bool = False
    bypass_lock_file: str = "data/BYPASS_LOCK"
    data_dir: str = "data"
    canary_secret: str = ""
    max_concurrent_requests: int = 256
    max_tarpit_slots: int = 64
    max_active_sessions: int = 1024
    session_ttl_seconds: int = 900
    window_seconds: int = 60
    window_max_events: int = 256
    suspicious_threshold: int = 40
    confirmed_threshold: int = 80
    tarpit_base_seconds: float = 6.0
    tarpit_max_seconds: float = 30.0
    bloat_min_bytes: int = 12288
    bloat_max_bytes: int = 24576
    soc_queue_maxsize: int = 2048
    soc_webhook_url: str = ""
    soc_webhook_token: str = ""
    soc_webhook_timeout_seconds: float = 3.0
    soc_webhook_max_retries: int = 3
    soc_syslog_host: str = ""
    soc_syslog_port: int = 5140
    soc_syslog_protocol: str = "udp"
    soc_log_max_bytes: int = 16777216
    soc_log_backups: int = 5
    deployment_mode: DeploymentMode = DeploymentMode.INLINE
    honeypot_persona: str = "enterprise_portal"
    trusted_proxies: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    spa_bootstrap_allowlist: list[str] = field(default_factory=list)
