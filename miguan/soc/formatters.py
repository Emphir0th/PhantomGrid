"""SOC telemetry formatters: ArcSight CEF, RFC5424 Syslog, and compact JSONL."""

from __future__ import annotations

import json

from miguan.models import SOCEvent, SOCStage

CEF_VERSION = "0"
CEF_VENDOR = "MIGUAN"
CEF_PRODUCT = "AntiAIAgentProxy"
CEF_DEVICE_VERSION = "1.0"

_SEVERITY_MAP: dict[str, int] = {
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}

_STAGE_DESCRIPTIONS: dict[SOCStage, str] = {
    SOCStage.RECON_DETECTED: "AI agent reconnaissance behavior detected",
    SOCStage.GRAPH_POISONED: "Deception routes injected into application bundle",
    SOCStage.TRAP_HIT: "MIGUAN decoy endpoint trap triggered",
    SOCStage.CANARY_REUSED: "MIGUAN canary token reused by attacker",
    SOCStage.TARPIT_ENGAGED: "Active tarpit and context bloat engaged",
    SOCStage.BYPASS_TOGGLED: "Emergency bypass switch toggled",
}


def _escape_cef_header(value: str) -> str:
    """Escape backslashes, pipes, and newlines for CEF header fields."""
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _escape_cef_ext(value: str) -> str:
    """Escape backslashes, equals signs, and newlines for CEF extension values."""
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _sanitize_syslog_field(value: str) -> str:
    """Ensure no raw line breaks break RFC5424 syslog framing."""
    return value.replace("\r", " ").replace("\n", " ").strip()


def _build_summary(event: SOCEvent) -> str:
    parts = [
        f"stage={event.stage.value}",
        f"level={event.threat_level.value}",
        f"path={event.path_family}",
        f"action={event.countermeasure}",
    ]
    if event.canary_id:
        parts.append(f"canary={event.canary_id}")
    if event.details:
        reason = event.details.get("reason")
        if reason is not None:
            parts.append(f"reason={reason}")
        signals = event.details.get("signals")
        if isinstance(signals, (list, tuple)) and signals:
            parts.append(f"signals={','.join(str(s) for s in signals)}")
    return " ".join(parts)


def format_cef(event: SOCEvent) -> str:
    """Format a SOCEvent as an ArcSight Common Event Format (CEF) string."""
    stage = _escape_cef_header(event.stage.value)
    desc = _escape_cef_header(
        _STAGE_DESCRIPTIONS.get(event.stage, f"{event.stage.value} event")
    )
    sev_num = _SEVERITY_MAP.get(event.severity.upper(), 5)

    ext_pairs = [
        f"src={_escape_cef_ext(event.source_ip)}",
        f"suser={_escape_cef_ext(event.session_id)}",
        f"requestMethod={_escape_cef_ext(event.method)}",
        f"cs1={_escape_cef_ext(event.path_family)}",
        f"cs2={_escape_cef_ext(event.canary_id or '')}",
        f"cs3={_escape_cef_ext(event.countermeasure)}",
        f"cs4={_escape_cef_ext(event.mitre_technique)}",
        f"cn1={event.score}",
        f"msg={_escape_cef_ext(_build_summary(event))}",
    ]

    header = (
        f"CEF:{CEF_VERSION}|{CEF_VENDOR}|{CEF_PRODUCT}|{CEF_DEVICE_VERSION}"
        f"|{stage}|{desc}|{sev_num}"
    )
    return f"{header}|{' '.join(ext_pairs)}"


def format_syslog_rfc5424(event: SOCEvent) -> bytes:
    """Wrap CEF payload in an RFC5424 syslog frame encoded as UTF-8 bytes."""
    timestamp = _sanitize_syslog_field(event.timestamp_iso) or "-"
    cef = format_cef(event)
    frame = f"<134>1 {timestamp} miguan-proxy MIGUAN - - - {cef}"
    return frame.encode("utf-8")


def format_json_line(event: SOCEvent) -> str:
    """Format a SOCEvent as a compact single-line JSON string."""
    return json.dumps(event.to_dict(), separators=(",", ":"), ensure_ascii=False)
