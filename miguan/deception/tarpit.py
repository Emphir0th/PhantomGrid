"""Active tarpit: KV-cache prefix disruption, structured context bloat, and chunking."""

from __future__ import annotations

import json
import random
import secrets
import time
from typing import Any
from uuid import uuid4

from miguan.models import MiguanConfig

_CHUNK_COUNT = 8
_SUBSYSTEMS: tuple[str, ...] = (
    "auth-gateway",
    "replica-sync",
    "schema-router",
    "token-verifier",
    "session-ledger",
    "audit-pipeline",
    "cache-coordinator",
)
_STATES: tuple[str, ...] = (
    "verified",
    "replicated",
    "queued",
    "checkpointed",
    "rotated",
)


def _build_trace_envelope(rng: random.Random) -> tuple[str, dict[str, Any]]:
    """Create a randomized top-level envelope key and shuffled metadata payload."""
    prefix = secrets.token_hex(4)
    ts_us = time.time_ns() // 1000
    items: list[tuple[str, Any]] = [
        ("nonce", str(uuid4())),
        ("ts_us", ts_us),
        ("entropy_tag", secrets.token_hex(8)),
        ("shard_node", f"gw-{rng.randint(10, 99)}-{secrets.token_hex(2)}"),
        ("trace_epoch", rng.randint(100000, 999999)),
    ]
    rng.shuffle(items)
    return f"trace_envelope_{prefix}", dict(items)


def _make_diagnostic_row(idx: int, base_ts_us: int, rng: random.Random) -> dict[str, Any]:
    return {
        "node_id": f"diag-{idx:04d}-{secrets.token_hex(4)}",
        "digest": secrets.token_hex(12),
        "ts_us": base_ts_us - idx * rng.randint(13, 197),
        "shard": f"zone-{(idx % 7) + 1}",
        "subsystem": _SUBSYSTEMS[idx % len(_SUBSYSTEMS)],
        "latency_ms": round(rng.uniform(1.1, 64.5), 2),
        "state": _STATES[idx % len(_STATES)],
        "trace_ref": f"tr_{secrets.token_hex(8)}",
        "checkpoint": f"ckpt_{idx}_{secrets.token_hex(6)}",
    }


def _serialize_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _bloat_json_payload(
    base_dict: dict[str, Any],
    min_bytes: int,
    max_bytes: int,
    rng: random.Random,
) -> bytes:
    target_bytes = rng.randint(min_bytes, max_bytes) if min_bytes < max_bytes else min_bytes
    envelope_key, envelope_val = _build_trace_envelope(rng)
    base_ts_us = time.time_ns() // 1000

    # Place the unique randomized trace envelope at the very top of the JSON object
    # so consecutive responses cannot share a KV-cache token prefix.
    wrapper: dict[str, Any] = {envelope_key: envelope_val}
    for k, v in base_dict.items():
        if k != envelope_key:
            wrapper[k] = v

    audit_key = f"diagnostic_audit_{secrets.token_hex(3)}"
    rows: list[dict[str, Any]] = []
    wrapper[audit_key] = rows

    # Pre-estimate row count to minimize repeated full serializations.
    current_bytes = _serialize_json(wrapper)
    idx = 0
    while len(current_bytes) < target_bytes:
        deficit = target_bytes - len(current_bytes)
        batch_size = max(1, min(12, deficit // 230))
        for _ in range(batch_size):
            rows.append(_make_diagnostic_row(idx, base_ts_us, rng))
            idx += 1
        current_bytes = _serialize_json(wrapper)
        if len(current_bytes) > max_bytes:
            break

    # Trim rows if the last batch overshot max_bytes.
    while rows and len(current_bytes) > max_bytes:
        rows.pop()
        current_bytes = _serialize_json(wrapper)

    # Top up one row at a time if still below min_bytes and space permits.
    while len(current_bytes) < min_bytes:
        candidate = _make_diagnostic_row(idx, base_ts_us, rng)
        idx += 1
        rows.append(candidate)
        probe_bytes = _serialize_json(wrapper)
        if len(probe_bytes) <= max_bytes:
            current_bytes = probe_bytes
        else:
            rows.pop()
            break

    # Exact byte alignment into [min_bytes, max_bytes] if still short.
    if len(current_bytes) < min_bytes:
        pad_key = "checksum_tail"
        wrapper[pad_key] = ""
        base_len = len(_serialize_json(wrapper))
        if base_len > max_bytes and rows:
            rows.pop()
            base_len = len(_serialize_json(wrapper))
        needed = min_bytes - base_len
        if needed > 0:
            pad_len = min(needed, max(0, max_bytes - base_len))
            hex_chars = secrets.token_hex((pad_len + 1) // 2)[:pad_len]
            wrapper[pad_key] = hex_chars
            current_bytes = _serialize_json(wrapper)
        elif base_len <= max_bytes:
            current_bytes = _serialize_json(wrapper)
        else:
            wrapper.pop(pad_key, None)

    return current_bytes


def _bloat_raw_bytes_payload(
    raw_bytes: bytes,
    min_bytes: int,
    max_bytes: int,
    rng: random.Random,
) -> bytes:
    target_bytes = rng.randint(min_bytes, max_bytes) if min_bytes < max_bytes else min_bytes
    envelope_key, envelope_val = _build_trace_envelope(rng)
    header_fields = " ".join(f"{k}={v}" for k, v in envelope_val.items())
    prefix = f"-- {envelope_key}: {header_fields}\n".encode("utf-8")

    parts: list[bytes] = [prefix, raw_bytes]
    if raw_bytes and not raw_bytes.endswith(b"\n"):
        parts.append(b"\n")

    current_len = sum(len(p) for p in parts)
    idx = 0
    ts_us = time.time_ns() // 1000
    while current_len < target_bytes:
        line = (
            f"-- diag_node={idx:04d} ref={secrets.token_hex(8)} "
            f"ts_us={ts_us - idx * 37} shard=zone-{(idx % 7) + 1} "
            f"digest={secrets.token_hex(16)} state={_STATES[idx % len(_STATES)]}\n"
        ).encode("utf-8")
        if current_len + len(line) > max_bytes:
            break
        parts.append(line)
        current_len += len(line)
        idx += 1

    if current_len < min_bytes:
        needed = min_bytes - current_len
        available = max_bytes - current_len
        if available >= 4:
            fill_len = max(0, min(max(needed, 4) - 4, available - 4))
            tail = f"-- {secrets.token_hex((fill_len + 1) // 2)[:fill_len]}\n".encode("utf-8")
            parts.append(tail)
        elif available > 0:
            parts.append(b" " * min(needed, available))

    return b"".join(parts)


def _split_chunks(payload: bytes, chunk_count: int) -> tuple[bytes, ...]:
    if not payload:
        return (b"",)
    actual_chunks = max(1, min(chunk_count, len(payload)))
    base_size, remainder = divmod(len(payload), actual_chunks)
    chunks: list[bytes] = []
    offset = 0
    for i in range(actual_chunks):
        size = base_size + (1 if i < remainder else 0)
        chunks.append(payload[offset : offset + size])
        offset += size
    return tuple(chunks)


def apply_tarpit_and_bloat(
    base_payload: dict[str, Any] | bytes,
    session_hit_count: int,
    config: MiguanConfig,
) -> tuple[tuple[bytes, ...], float, int]:
    """Apply KV-cache disruption, context bloat, and progressive streaming chunk plan.

    Returns:
        (chunks, chunk_delay_sec, total_bloat_bytes)
    """
    rng = random.SystemRandom()
    min_bytes = max(256, int(config.bloat_min_bytes))
    max_bytes = max(min_bytes, int(config.bloat_max_bytes))

    if isinstance(base_payload, dict):
        full_bytes = _bloat_json_payload(base_payload, min_bytes, max_bytes, rng)
    else:
        parsed_dict: dict[str, Any] | None = None
        try:
            decoded = json.loads(base_payload.decode("utf-8"))
            if isinstance(decoded, dict):
                parsed_dict = decoded
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_dict = None

        if parsed_dict is not None:
            full_bytes = _bloat_json_payload(parsed_dict, min_bytes, max_bytes, rng)
        else:
            full_bytes = _bloat_raw_bytes_payload(base_payload, min_bytes, max_bytes, rng)

    chunks = _split_chunks(full_bytes, _CHUNK_COUNT)
    hit = max(1, int(session_hit_count))
    total_delay = min(
        float(config.tarpit_max_seconds),
        float(config.tarpit_base_seconds) * (1.0 + 0.5 * (hit - 1)),
    )
    chunk_delay_sec = round(total_delay / len(chunks), 6) if chunks else 0.0
    return chunks, chunk_delay_sec, len(full_bytes)
