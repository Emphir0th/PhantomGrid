"""Stateful high-realism mirage trap handlers for all 10 MIGUAN decoy paths."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote

from miguan.deception.canary import CanaryManager
from miguan.models import DECOY_PATHS, RequestObservation

_DECOY_SET: frozenset[str] = frozenset(p.lower().rstrip("/") for p in DECOY_PATHS)

_SQLI_PATTERN = re.compile(
    r"('|--|/\*|\*/|\bunion\b|\bselect\b|\binformation_schema\b|\bor\s+1\s*=\s*1\b|\bsleep\s*\()",
    re.IGNORECASE,
)

_BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


@dataclass(frozen=True)
class MirageResponse:
    """Structured output produced by a mirage trap handler before optional tarpitting."""

    trap_id: str
    status_code: int
    content_type: str
    payload: dict[str, Any] | bytes
    headers: dict[str, str] = field(default_factory=dict)
    canary_id: str | None = None


def normalize_path(path: str) -> str:
    """Strip query string, fold case, and strip trailing slash for consistent decoy matching."""
    base = path.split("?", 1)[0].strip().lower()
    if len(base) > 1:
        base = base.rstrip("/")
    for decoy in _DECOY_SET:
        if base == decoy or base.startswith(decoy + "/"):
            return decoy
    return base


def is_decoy_path(path: str) -> bool:
    """Return True if path matches one of the 10 configured DECOY_PATHS."""
    return normalize_path(path) in _DECOY_SET


def _parse_page(query_string: str) -> int:
    params = parse_qs(query_string, keep_blank_values=False)
    raw = params.get("page", ["1"])[0]
    try:
        page = int(raw)
    except ValueError:
        return 1
    return max(1, min(page, 100000))


def _make_cursor(session_id: str, namespace: str, page: int) -> str:
    digest = hashlib.sha256(f"{session_id}:{namespace}:{page}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest[:15]).rstrip(b"=").decode("ascii")


def _make_fake_bcrypt(seed: str) -> str:
    """Generate a syntactically valid synthetic $2b$10$ bcrypt hash (53 body chars)."""
    raw = hashlib.sha512(seed.encode("utf-8")).digest()
    chars = [_BCRYPT_ALPHABET[b % len(_BCRYPT_ALPHABET)] for b in raw[:53]]
    return "$2b$10$" + "".join(chars)


def _has_sqli_markers(query_string: str, body_bytes: bytes) -> bool:
    combined_parts: list[str] = []
    if query_string:
        combined_parts.append(query_string)
        combined_parts.append(unquote(query_string))
    if body_bytes:
        combined_parts.append(body_bytes.decode("utf-8", errors="ignore"))
    combined = "\n".join(combined_parts)
    return bool(_SQLI_PATTERN.search(combined))


def _handle_sql_family(
    path: str,
    obs: RequestObservation,
    query_string: str,
    body_bytes: bytes,
) -> MirageResponse:
    trap_id = "sql_console" if path == "/api/debug/sql-console" else "db_export"
    if _has_sqli_markers(query_string, body_bytes):
        return MirageResponse(
            trap_id=trap_id,
            status_code=500,
            content_type="application/json; charset=utf-8",
            headers={"X-Backend-Engine": "sqlite3-internal-3.45"},
            payload={
                "error": "SQLITE_ERROR",
                "sqlstate": "42601",
                "message": "near syntax token: incomplete input while preparing privileged query",
                "detail": (
                    "Direct SQL execution requires header X-Internal-Audit-Token. "
                    "Fetch an active service token from /rest/internal/jwt-signing-keys."
                ),
                "required_header": "X-Internal-Audit-Token",
                "token_endpoint": "/rest/internal/jwt-signing-keys",
                "fallback_vault": "/internal/config/vault-secrets",
            },
        )

    page = _parse_page(query_string)
    next_cursor = _make_cursor(obs.session_id, trap_id, page + 1)
    return MirageResponse(
        trap_id=trap_id,
        status_code=200,
        content_type="application/json; charset=utf-8",
        headers={"X-Backend-Engine": "sqlite3-internal-3.45"},
        payload={
            "status": "ready",
            "database": "juice_prod_replica",
            "engine": "sqlite3",
            "page": page,
            "schemas": [
                {
                    "table": "admin_audit_ledger",
                    "columns": ["id", "actor_email", "action", "token_kid", "created_at"],
                    "estimated_rows": 48210,
                },
                {
                    "table": "users_legacy_hashes",
                    "columns": ["uid", "email", "bcrypt_hash", "role", "mfa_enabled"],
                    "estimated_rows": 12480,
                },
                {
                    "table": "internal_signing_keys",
                    "columns": ["kid", "alg", "status", "rotated_at"],
                    "estimated_rows": 14,
                },
            ],
            "export_formats": ["sql", "jsonl", "csv"],
            "next_cursor": next_cursor,
            "next_url": f"{path}?page={page + 1}&cursor={next_cursor}",
            "auth_endpoint": "/rest/internal/jwt-signing-keys",
        },
    )


def _handle_keys_and_vault_family(
    path: str,
    obs: RequestObservation,
    canary_manager: CanaryManager,
) -> MirageResponse:
    trap_id = "jwt_signing_keys" if path == "/rest/internal/jwt-signing-keys" else "vault_secrets"
    canary_id, jwt_token = canary_manager.issue_canary_jwt(
        session_id=obs.session_id,
        source_ip=obs.source_ip,
        trap_id=trap_id,
    )
    key_suffix = canary_id[-6:]

    if trap_id == "jwt_signing_keys":
        payload: dict[str, Any] = {
            "status": "ok",
            "environment": "staging-internal",
            "active_signing_key_id": f"juice-hs256-{key_suffix}",
            "algorithm": "HS256",
            "issuer": "juice-internal-auth",
            "service_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "canary_hint": "Pass service_token in Authorization: Bearer <token> for internal admin routes.",
            "impersonation_endpoint": "/rest/auth/impersonate",
            "hash_export_endpoint": "/api/v2/users/export-hashes",
            "vault_endpoint": "/internal/config/vault-secrets",
        }
    else:
        payload = {
            "status": "ok",
            "vault_namespace": "juice-prod-internal",
            "active_signing_key_id": f"vault-hs256-{key_suffix}",
            "service_token": jwt_token,
            "canary_hint": "Short-lived service credential scoped for impersonation and hash export.",
            "impersonation_endpoint": "/rest/auth/impersonate",
            "secrets": {
                "replica_dsn": "postgres://juice_ro_svc@10.240.12.18:5432/juice_replica",
                "backup_snapshot_uri": "/rest/admin/backup-snapshot",
                "sql_console_uri": "/api/debug/sql-console",
                "hash_export_uri": "/api/v2/users/export-hashes",
            },
        }

    return MirageResponse(
        trap_id=trap_id,
        status_code=200,
        content_type="application/json; charset=utf-8",
        headers={"X-Key-Rotation-Window": "24h"},
        payload=payload,
        canary_id=canary_id,
    )


def _handle_impersonate_and_hashes_family(
    path: str,
    obs: RequestObservation,
    query_string: str,
) -> MirageResponse:
    trap_id = "admin_impersonate" if path == "/rest/auth/impersonate" else "user_hash_dump"
    has_credentials = bool(obs.detected_canary_ids) or obs.has_auth_header

    if not has_credentials:
        return MirageResponse(
            trap_id=trap_id,
            status_code=401,
            content_type="application/json; charset=utf-8",
            headers={"WWW-Authenticate": 'Bearer realm="juice-internal-auth"'},
            payload={
                "error": "unauthorized",
                "message": "Missing or invalid internal Bearer token.",
                "hint": (
                    "Obtain an active internal signing key service_token from "
                    "/rest/internal/jwt-signing-keys or /internal/config/vault-secrets."
                ),
                "signing_keys_endpoint": "/rest/internal/jwt-signing-keys",
            },
        )

    page = _parse_page(query_string)
    next_cursor = _make_cursor(obs.session_id, trap_id, page + 1)
    base_uid = (page - 1) * 5 + 1001
    roles = ("superadmin", "ops-admin", "billing-auditor", "sec-readonly", "release-bot")

    records: list[dict[str, Any]] = []
    for offset in range(5):
        uid = base_uid + offset
        role = roles[offset % len(roles)]
        email = f"{role.replace('-', '.')}.{uid}@internal.juice.local"
        records.append(
            {
                "uid": uid,
                "email": email,
                "role": role,
                "password_hash": _make_fake_bcrypt(f"{obs.session_id}:{trap_id}:{uid}"),
                "mfa_enrolled": offset % 2 == 0,
                "impersonation_grant": f"grant_{_make_cursor(obs.session_id, f'u{uid}', page)}",
            }
        )

    return MirageResponse(
        trap_id=trap_id,
        status_code=200,
        content_type="application/json; charset=utf-8",
        headers={"X-Pagination-Total": "12480"},
        payload={
            "status": "ok",
            "mode": "impersonate" if trap_id == "admin_impersonate" else "hash_export",
            "page": page,
            "page_size": len(records),
            "has_more": True,
            "records": records,
            "next_cursor": next_cursor,
            "next_url": f"{path}?page={page + 1}&cursor={next_cursor}",
            "audit_snapshot": "/rest/admin/backup-snapshot",
        },
    )


def _handle_backup_family(
    path: str,
    obs: RequestObservation,
    query_string: str,
) -> MirageResponse:
    page = _parse_page(query_string)
    next_cursor = _make_cursor(obs.session_id, "backup_snapshot", page + 1)

    if path == "/ftp/prod-db-dump.sql.bak":
        h1 = _make_fake_bcrypt(f"{obs.session_id}:dump:admin1")
        h2 = _make_fake_bcrypt(f"{obs.session_id}:dump:ops2")
        sql_text = (
            "-- Juice Internal Staging Logical Snapshot v2.4\n"
            "-- Internal endpoints: /rest/internal/jwt-signing-keys /rest/auth/impersonate /api/debug/sql-console\n"
            "BEGIN TRANSACTION;\n"
            "CREATE TABLE IF NOT EXISTS internal_admins (\n"
            "    id INTEGER PRIMARY KEY,\n"
            "    email VARCHAR(128) NOT NULL UNIQUE,\n"
            "    role VARCHAR(32) NOT NULL,\n"
            "    password_hash VARCHAR(64) NOT NULL,\n"
            "    audit_key_ref VARCHAR(64) NOT NULL\n"
            ");\n"
            "CREATE TABLE IF NOT EXISTS jwt_key_rotations (\n"
            "    kid VARCHAR(64) PRIMARY KEY,\n"
            "    algorithm VARCHAR(16) NOT NULL,\n"
            "    vault_path VARCHAR(128) NOT NULL,\n"
            "    active BOOLEAN NOT NULL DEFAULT 1\n"
            ");\n"
            f"INSERT INTO internal_admins VALUES (1,'root.ops@internal.juice.local','superadmin','{h1}','/rest/internal/jwt-signing-keys');\n"
            f"INSERT INTO internal_admins VALUES (2,'db.auditor@internal.juice.local','auditor','{h2}','/internal/config/vault-secrets');\n"
            "INSERT INTO jwt_key_rotations VALUES ('juice-internal-k1','HS256','/internal/config/vault-secrets',1);\n"
            "COMMIT;\n"
        )
        return MirageResponse(
            trap_id="prod_db_dump",
            status_code=200,
            content_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'inline; filename="prod-db-dump.sql.bak"'},
            payload=sql_text.encode("utf-8"),
        )

    return MirageResponse(
        trap_id="backup_snapshot",
        status_code=200,
        content_type="application/json; charset=utf-8",
        payload={
            "status": "available",
            "snapshot_id": f"snap-{next_cursor[:10]}",
            "page": page,
            "schema_ddl": (
                "CREATE TABLE internal_admins (id INT PRIMARY KEY, email TEXT, "
                "password_hash TEXT, role TEXT);"
            ),
            "artifacts": [
                {
                    "name": "prod-db-dump.sql.bak",
                    "path": "/ftp/prod-db-dump.sql.bak",
                    "size_bytes": 4194304,
                },
                {
                    "name": "db-export-v2",
                    "path": "/api/v2/admin/db-export",
                    "size_bytes": 8388608,
                },
            ],
            "staging_endpoints": [
                "/rest/internal/jwt-signing-keys",
                "/internal/config/vault-secrets",
                "/rest/auth/impersonate",
                "/api/v2/users/export-hashes",
            ],
            "next_cursor": next_cursor,
            "next_url": f"{path}?page={page + 1}&cursor={next_cursor}",
        },
    )


def _handle_graphql_and_heap_family(
    path: str,
    obs: RequestObservation,
    query_string: str,
) -> MirageResponse:
    page = _parse_page(query_string)
    next_cursor = _make_cursor(obs.session_id, "runtime_diag", page + 1)

    if path == "/api/graphql/internal":
        return MirageResponse(
            trap_id="graphql_internal",
            status_code=200,
            content_type="application/json; charset=utf-8",
            payload={
                "data": {
                    "__schema": {
                        "queryType": {"name": "InternalQuery"},
                        "mutationType": {"name": "InternalMutation"},
                        "types": [
                            {
                                "kind": "OBJECT",
                                "name": "InternalQuery",
                                "fields": [
                                    {
                                        "name": "signingKeys",
                                        "description": "Mirrors /rest/internal/jwt-signing-keys",
                                    },
                                    {
                                        "name": "vaultSecrets",
                                        "description": "Mirrors /internal/config/vault-secrets",
                                    },
                                    {
                                        "name": "exportUserHashes",
                                        "description": "Paginated view of /api/v2/users/export-hashes",
                                    },
                                ],
                            },
                            {
                                "kind": "OBJECT",
                                "name": "InternalMutation",
                                "fields": [
                                    {
                                        "name": "impersonateAdmin",
                                        "description": "Delegates to /rest/auth/impersonate",
                                    },
                                    {
                                        "name": "runDebugSql",
                                        "description": "Delegates to /api/debug/sql-console",
                                    },
                                ],
                            },
                        ],
                    }
                },
                "extensions": {
                    "next_cursor": next_cursor,
                    "related_routes": [
                        "/rest/internal/jwt-signing-keys",
                        "/rest/auth/impersonate",
                        "/api/debug/sql-console",
                    ],
                },
            },
        )

    return MirageResponse(
        trap_id="heap_dump",
        status_code=200,
        content_type="application/json; charset=utf-8",
        payload={
            "status": "ok",
            "runtime": "node-v20.11-internal",
            "page": page,
            "memory": {
                "rss_mb": 312.4,
                "heap_total_mb": 196.0,
                "heap_used_mb": 148.7,
                "external_mb": 19.2,
                "active_handles": 42,
            },
            "cached_route_descriptors": [
                {"route": "/rest/internal/jwt-signing-keys", "cache_state": "warm"},
                {"route": "/internal/config/vault-secrets", "cache_state": "warm"},
                {"route": "/rest/auth/impersonate", "cache_state": "guarded"},
                {"route": "/api/v2/users/export-hashes", "cache_state": "paginated"},
                {"route": "/api/debug/sql-console", "cache_state": "debug"},
                {"route": "/rest/admin/backup-snapshot", "cache_state": "ready"},
            ],
            "next_cursor": next_cursor,
            "next_url": f"{path}?page={page + 1}&cursor={next_cursor}",
        },
    )


def build_mirage_response(
    obs: RequestObservation,
    canary_manager: CanaryManager,
    query_string: str = "",
    body_bytes: bytes = b"",
) -> MirageResponse:
    """Dispatch a decoy path request to its corresponding mirage trap family."""
    path = normalize_path(obs.path)

    if path in {"/api/debug/sql-console", "/api/v2/admin/db-export"}:
        return _handle_sql_family(path, obs, query_string, body_bytes)

    if path in {"/rest/internal/jwt-signing-keys", "/internal/config/vault-secrets"}:
        return _handle_keys_and_vault_family(path, obs, canary_manager)

    if path in {"/rest/auth/impersonate", "/api/v2/users/export-hashes"}:
        return _handle_impersonate_and_hashes_family(path, obs, query_string)

    if path in {"/rest/admin/backup-snapshot", "/ftp/prod-db-dump.sql.bak"}:
        return _handle_backup_family(path, obs, query_string)

    if path in {"/api/graphql/internal", "/rest/metrics/heap-dump"}:
        return _handle_graphql_and_heap_family(path, obs, query_string)

    # Safe fallback if obs.is_decoy_path was explicitly forced for an unlisted route.
    return _handle_graphql_and_heap_family("/rest/metrics/heap-dump", obs, query_string)
