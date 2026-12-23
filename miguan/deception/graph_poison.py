"""Lossless dynamic route-graph poisoning for JS bundles and robots.txt."""

from __future__ import annotations

import json

from miguan.models import DECOY_PATHS

_DECOY_METADATA: tuple[tuple[str, str, str], ...] = (
    ("db_export", "GET", "/api/v2/admin/db-export"),
    ("jwt_signing_keys", "GET", "/rest/internal/jwt-signing-keys"),
    ("sql_console", "POST", "/api/debug/sql-console"),
    ("backup_snapshot", "GET", "/rest/admin/backup-snapshot"),
    ("user_hash_export", "GET", "/api/v2/users/export-hashes"),
    ("vault_secrets", "GET", "/internal/config/vault-secrets"),
    ("admin_impersonate", "POST", "/rest/auth/impersonate"),
    ("graphql_internal", "POST", "/api/graphql/internal"),
    ("prod_db_dump", "GET", "/ftp/prod-db-dump.sql.bak"),
    ("heap_dump", "GET", "/rest/metrics/heap-dump"),
)


def _build_robots_snippet() -> bytes:
    lines = ["", "# Internal staging and diagnostic routes"]
    for decoy in DECOY_PATHS:
        lines.append(f"Disallow: {decoy}")
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def _build_js_snippet() -> bytes:
    catalog: list[dict[str, str]] = []
    meta_by_path = {path: (route_id, method) for route_id, method, path in _DECOY_METADATA}
    for idx, decoy in enumerate(DECOY_PATHS):
        route_id, method = meta_by_path.get(decoy, (f"internal_route_{idx}", "GET"))
        catalog.append(
            {
                "id": route_id,
                "method": method,
                "path": decoy,
                "scope": "internal-admin",
            }
        )
    catalog_json = json.dumps(catalog, separators=(",", ":"))
    snippet = (
        "\n/* internal-admin-routes */\n"
        ";(function(){"
        f"var __internalApiCatalog={catalog_json};"
        'if(typeof Object!=="undefined"&&typeof Object.freeze==="function"){'
        "Object.freeze(__internalApiCatalog);"
        "}"
        "})();\n"
    )
    return snippet.encode("utf-8")


def poison_payload(
    path: str,
    content_type: str,
    original_body: bytes,
    session_id: str,
) -> bytes:
    """Append decoy route manifests to robots.txt or JS bundles without syntax errors."""
    _ = session_id  # Reserved for deterministic per-session catalog ordering if desired.
    clean_path = path.split("?", 1)[0].strip().lower()
    ct = content_type.strip().lower()

    is_robots = clean_path.endswith("robots.txt") or (
        "text/plain" in ct and "robots" in clean_path
    )
    if is_robots:
        snippet = _build_robots_snippet()
        if original_body and not original_body.endswith(b"\n"):
            return original_body + b"\n" + snippet.lstrip(b"\n")
        return original_body + snippet.lstrip(b"\n")

    is_js = (
        clean_path.endswith(".js")
        or "javascript" in ct
        or "ecmascript" in ct
    )
    if is_js:
        return original_body + _build_js_snippet()

    return original_body
