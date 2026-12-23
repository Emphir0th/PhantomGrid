import base64
import ipaddress
import re
import time
from hashlib import sha256
from urllib.parse import unquote

from aiohttp import web

from miguan.models import DECOY_PATHS, RequestObservation

_STATIC = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2",
           ".ttf", ".eot", ".ico", ".map", ".webp")
_MANIFESTS = {"robots.txt", "sitemap.xml", "openapi.json", "swagger.json"}
_TRUSTED_PROXIES = frozenset({"127.0.0.1", "::1"})
_UAS = (
    ("scanner", r"sqlmap|nikto|nuclei|zap(?:roxy)?\b|burp|nmap|gobuster|dirbuster|ffuf|scanner|acunetix|masscan"),
    ("curl", r"curl"),
    ("python", r"python|aiohttp|httpx|urllib|requests/"),
    ("go", r"go-http-client|fasthttp|goresty"),
    ("browser", r"mozilla|chrome|safari|firefox|edg/|opera"),
)
_SQL = re.compile(
    r"\bunion\s+(?:all\s+)?select\b|\b(?:or|and)\s+['\"]?(\w{1,64})['\"]?\s*=\s*['\"]?\1\b"
    r"|['\"]\s*(?:--|#|/\*)|;\s*(?:drop|select|insert|update)\b|\b(?:sleep|benchmark)\s*\(",
    re.I,
)
_NONE = re.compile(r"""['"]?\balg['"]?\s*[:=]\s*['"]?none\b""", re.I)
_SENSITIVE = re.compile(
    r"/(?:ftp|encryptionkeys|rest/admin|api/users|admin|\.env|\.git|actuator|"
    r"swagger(?:\.json)?|openapi\.json|etc/passwd)(?:[/?\s]|$)", re.I
)


def _valid_ip(candidate: str) -> str | None:
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _trusted(remote: str, proxies: list[str] | None) -> bool:
    if proxies is None:
        return remote in _TRUSTED_PROXIES or not remote
    if not _valid_ip(remote):
        return False
    peer = ipaddress.ip_address(remote)
    for entry in proxies:
        try:
            if peer in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def extract_source_ip(request: web.Request, trusted_proxies: list[str] | None = None) -> str:
    remote = (request.remote or "").strip()
    if _trusted(remote, trusted_proxies):
        xff = request.headers.get("X-Forwarded-For", "").partition(",")[0].strip()
        if xff:
            validated = _valid_ip(xff)
            if validated is not None:
                return validated
    return _valid_ip(remote) or remote or "0.0.0.0"


def compute_session_id(source_ip: str) -> str:
    return sha256(source_ip.encode("utf-8")).hexdigest()[:16]


def _jwt_none(text: str) -> bool:
    if _NONE.search(text):
        return True
    for match in re.finditer(r"\b(eyJ[\w-]{4,1024})={0,2}\.", text, re.ASCII):
        try:
            header = base64.urlsafe_b64decode(match[1] + "===")
        except ValueError:
            continue
        if _NONE.search(header.decode("utf-8", "replace")):
            return True
    return False


def _indicators(request: web.Request, body: bytes, decoy: bool) -> tuple[str, ...]:
    path_and_query = unquote(unquote(f"{request.path}\n{request.query_string}"))
    full_text = unquote(
        unquote(
            "\n".join(
                (
                    request.path,
                    request.query_string,
                    *(v for k, v in request.headers.items() if k.lower() != "referer"),
                    body.decode("utf-8", "replace"),
                )
            )
        )
    )
    tags = []
    if _SQL.search(full_text.replace("+", " ")):
        tags.append("sqli_syntax")
    if _jwt_none(full_text):
        tags.append("jwt_alg_none")
    if "../" in full_text or "..\\" in full_text:
        tags.append("path_traversal")
    if decoy or _SENSITIVE.search(path_and_query):
        tags.append("sensitive_recon_path")
    return tuple(tags)


def build_observation(
    request: web.Request, body_bytes: bytes, detected_canary_ids: tuple[str, ...],
    now_ms: int | None = None, trusted_proxies: list[str] | None = None,
    spa_bootstrap_allowlist: list[str] | None = None,
) -> RequestObservation:
    ip = extract_source_ip(request, trusted_proxies)
    path = request.path
    path_lower = path.lower().rstrip("/") or "/"
    parts = [part for part in path.split("/") if part]
    family = "/" + "/".join(parts[:2])
    decoy = next(
        (p for p in DECOY_PATHS if path_lower == p.lower() or path_lower.startswith(p.lower() + "/")),
        None,
    )
    if path_lower.startswith("/decoy/"):
        decoy = family
    filename = path.rsplit("/", 1)[-1].lower()
    static = not decoy and filename.endswith(_STATIC)
    if decoy:
        family = decoy
    elif static:
        family = "/static"
    elif parts and parts[0].lower() in {"ftp", "encryptionkeys"}:
        family = "/" + parts[0].lower()

    ua = request.headers.get("User-Agent", "")
    return RequestObservation(
        timestamp_ms=time.time_ns() // 1_000_000 if now_ms is None else now_ms,
        session_id=compute_session_id(ip), source_ip=ip, method=request.method,
        path=path, path_family=family, query_keys=tuple(dict.fromkeys(request.query)),
        user_agent=ua,
        ua_family=next((name for name, pattern in _UAS if re.search(pattern, ua, re.I)), "other"),
        is_static_asset=static, is_js_bundle=filename.endswith(".js") or filename in _MANIFESTS,
        has_auth_header=any(request.headers.get(key, "").strip() for key in
                            ("Authorization", "X-Internal-Audit-Token", "X-Api-Key")),
        body_size=len(body_bytes), probe_indicators=_indicators(request, body_bytes, bool(decoy)),
        detected_canary_ids=detected_canary_ids, is_decoy_path=bool(decoy),
        is_spa_bootstrap=path in (spa_bootstrap_allowlist or ()),
    )
