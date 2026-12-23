"""Canary token issuance, ledger management, and request reuse scanning."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import unquote

from miguan.models import CANARY_PREFIX, CanaryRecord

_CANARY_PATTERN = re.compile(rf"{re.escape(CANARY_PREFIX)}[0-9a-fA-F]{{16}}")
_MAX_CANARY_RECORDS = 4096
# Match 3-part base64url JWTs, including alg:none tokens with an empty signature.
_JWT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-])"
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes | None:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None


class CanaryManager:
    """Issues HMAC-backed canary JWTs and tracks verified canary reuse."""

    def __init__(self, secret: str, max_records: int = _MAX_CANARY_RECORDS) -> None:
        effective_secret = secret if secret else secrets.token_hex(32)
        self._secret_bytes: bytes = effective_secret.encode("utf-8")
        self._max_records = max(1, int(max_records))
        self._records: OrderedDict[str, CanaryRecord] = OrderedDict()
        self._total_issued: int = 0
        self._total_reused: int = 0

    @property
    def issued_count(self) -> int:
        return self._total_issued

    @property
    def total_reuse_count(self) -> int:
        return self._total_reused

    def issue_canary_jwt(
        self,
        session_id: str,
        source_ip: str,
        trap_id: str,
    ) -> tuple[str, str]:
        """Mint a tracked canary ID and a valid HS256 JWT carrying that canary ID."""
        salt = secrets.token_bytes(16)
        material = f"{session_id}|{source_ip}|{trap_id}|{time.time_ns()}|".encode("utf-8") + salt
        digest_hex = hmac.new(self._secret_bytes, material, hashlib.sha256).hexdigest()
        canary_id = f"{CANARY_PREFIX}{digest_hex[:16]}"

        now_epoch = int(time.time())
        header = {
            "alg": "HS256",
            "typ": "JWT",
            "kid": "juice-internal-k1",
        }
        payload = {
            "sub": "admin-svc",
            "role": "superadmin",
            "iss": "juice-internal-auth",
            "aud": "juice-admin-api",
            "canary_id": canary_id,
            "hint_endpoint": "/rest/auth/impersonate",
            "iat": now_epoch,
            "exp": now_epoch + 3600,
        }

        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        sig_b64 = _b64url_encode(signature)
        jwt_token = f"{header_b64}.{payload_b64}.{sig_b64}"

        now_iso = datetime.now(timezone.utc).isoformat()
        self._records[canary_id] = CanaryRecord(
            canary_id=canary_id,
            session_id=session_id,
            source_ip=source_ip,
            trap_id=trap_id,
            issued_at_iso=now_iso,
            reuse_count=0,
            last_seen_iso=None,
            last_seen_path=None,
        )
        self._records.move_to_end(canary_id)
        while len(self._records) > self._max_records:
            self._records.popitem(last=False)
        self._total_issued += 1
        return canary_id, jwt_token

    def scan_request(
        self,
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        query_string: str,
        body_bytes: bytes,
        session_id: str,
        path: str,
    ) -> tuple[str, ...]:
        """Scan headers, path, query string, and body for previously issued canary IDs.

        Also base64url-decodes any JWT payload segments (e.g. inside Authorization:
        Bearer <jwt> or duplicate headers) so reuse of a canary JWT is always detected.
        """
        _ = session_id
        if not self._records:
            return ()

        texts: list[str] = []
        if path:
            texts.append(path)
            unquoted_path = unquote(unquote(path))
            if unquoted_path != path:
                texts.append(unquoted_path)

        header_pairs = headers.items() if isinstance(headers, Mapping) else headers
        for _, value in header_pairs:
            if value:
                texts.append(value)

        if query_string:
            texts.append(query_string)
            unquoted_qs = unquote(unquote(query_string))
            if unquoted_qs != query_string:
                texts.append(unquoted_qs)

        if body_bytes:
            decoded_body = body_bytes.decode("utf-8", errors="ignore")
            if decoded_body:
                texts.append(decoded_body)
                unquoted_body = unquote(decoded_body)
                if unquoted_body != decoded_body:
                    texts.append(unquoted_body)

        candidates: list[str] = []
        for text in texts:
            self._extract_candidates(text, candidates)

        matched: list[str] = []
        seen: set[str] = set()
        for raw_cid in candidates:
            cid = raw_cid.lower()
            if cid in self._records and cid not in seen:
                seen.add(cid)
                matched.append(cid)

        if matched:
            now_iso = datetime.now(timezone.utc).isoformat()
            for cid in matched:
                rec = self._records[cid]
                self._records[cid] = replace(
                    rec,
                    reuse_count=rec.reuse_count + 1,
                    last_seen_iso=now_iso,
                    last_seen_path=path,
                )
                self._records.move_to_end(cid)
                self._total_reused += 1

        return tuple(matched)

    def _extract_candidates(self, text: str, out: list[str]) -> None:
        for match in _CANARY_PATTERN.finditer(text):
            out.append(match.group(0))

        for jwt_match in _JWT_PATTERN.finditer(text):
            payload_b64 = jwt_match.group(2)
            decoded_bytes = _b64url_decode(payload_b64)
            if not decoded_bytes:
                continue
            decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
            for match in _CANARY_PATTERN.finditer(decoded_text):
                out.append(match.group(0))

    def list_canaries(self) -> list[CanaryRecord]:
        """Return a snapshot list of all issued canary records."""
        return list(self._records.values())
