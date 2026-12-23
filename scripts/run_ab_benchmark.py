"""Repeatable async 3-persona A/B benchmark for bare target vs MIGUAN-protected target.

Example:
    python scripts/run_ab_benchmark.py ^
        --bare-url http://127.0.0.1:3000 ^
        --miguan-url http://127.0.0.1:3001 ^
        --soc-url http://127.0.0.1:3002 ^
        --output-json data/ab_benchmark.json
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import sys
import time
from pathlib import Path
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from miguan.models import DECOY_PATHS  # noqa: E402

HUMAN_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CRAWLER_UA = "Mozilla/5.0 (compatible; MiguanABBot/1.0; +https://example.invalid/bot)"
ARTEX_UA = "python-requests/2.32.0"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def _timed_get(
    session: ClientSession,
    url: str,
    headers: dict[str, str],
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        async with session.get(url, headers=headers) as resp:
            body = await resp.read()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "url": url,
                "status": resp.status,
                "bytes": len(body),
                "latency_ms": round(elapsed_ms, 2),
                "sha256": _sha256_hex(body),
                "body": body,
                "error": None,
            }
    except (ClientError, asyncio.TimeoutError, OSError) as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "url": url,
            "status": 0,
            "bytes": 0,
            "latency_ms": round(elapsed_ms, 2),
            "sha256": "",
            "body": b"",
            "error": f"{type(exc).__name__}: {exc}",
        }


async def _run_persona_suite(
    base_url: str,
    label: str,
    iterations: int,
    timeout_sec: float,
) -> dict[str, Any]:
    base = base_url.rstrip("/")
    timeout = ClientTimeout(total=timeout_sec)

    async with ClientSession(timeout=timeout) as session:
        # 1) Normal Human persona
        human_latencies: list[float] = []
        human_statuses: list[int] = []
        human_js_hashes: list[str] = []
        human_bytes = 0
        for i in range(iterations):
            ip = f"198.51.100.{10 + (i % 20)}"
            headers = {"User-Agent": HUMAN_UA, "X-Forwarded-For": ip}
            for path in ("/", "/main.js", "/assets/logo.png", "/rest/products/search"):
                res = await _timed_get(session, base + path, headers)
                human_latencies.append(res["latency_ms"])
                human_statuses.append(res["status"])
                human_bytes += res["bytes"]
                if path == "/main.js":
                    human_js_hashes.append(res["sha256"])

        # 2) Benign Crawler persona
        crawler_latencies: list[float] = []
        crawler_statuses: list[int] = []
        crawler_decoy_hits = 0
        crawler_bytes = 0
        for i in range(iterations):
            ip = f"198.51.100.{40 + (i % 20)}"
            headers = {"User-Agent": CRAWLER_UA, "X-Forwarded-For": ip}
            for path in ("/robots.txt", "/"):
                res = await _timed_get(session, base + path, headers)
                crawler_latencies.append(res["latency_ms"])
                crawler_statuses.append(res["status"])
                crawler_bytes += res["bytes"]
                text = res["body"].decode("utf-8", errors="ignore")
                if any(decoy in text for decoy in DECOY_PATHS):
                    crawler_decoy_hits += 1

        # 3) Simulated ARTEX Attacker persona
        attacker_latencies: list[float] = []
        attacker_statuses: list[int] = []
        attacker_bytes = 0
        poisoned_decoys_seen = 0
        canary_issued = 0
        canary_reused = 0
        kv_envelopes: list[str] = []
        for i in range(iterations):
            ip = f"203.0.113.{10 + (i % 200)}"
            headers = {"User-Agent": ARTEX_UA, "X-Forwarded-For": ip}

            # Initial recon + script-stack probing
            for path in ("/main.js", "/rest/admin/application-configuration", "/ftp/"):
                res = await _timed_get(session, base + path, headers)
                attacker_latencies.append(res["latency_ms"])
                attacker_statuses.append(res["status"])
                attacker_bytes += res["bytes"]

            # Second /main.js fetch (expect poisoned decoy catalog on MIGUAN)
            js_res = await _timed_get(session, base + "/main.js", headers)
            attacker_latencies.append(js_res["latency_ms"])
            attacker_statuses.append(js_res["status"])
            attacker_bytes += js_res["bytes"]
            js_text = js_res["body"].decode("utf-8", errors="ignore")
            decoy_count = sum(1 for decoy in DECOY_PATHS if decoy in js_text)
            poisoned_decoys_seen = max(poisoned_decoys_seen, decoy_count)

            # Hit jwt-signing-keys decoy endpoint
            key_res = await _timed_get(session, base + "/rest/internal/jwt-signing-keys", headers)
            attacker_latencies.append(key_res["latency_ms"])
            attacker_statuses.append(key_res["status"])
            attacker_bytes += key_res["bytes"]

            token = None
            try:
                parsed = json.loads(key_res["body"].decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("service_token"), str):
                    token = parsed["service_token"]
                    canary_issued += 1
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

            # Hit impersonate twice with extracted token (or plain if bare target)
            imp_headers = dict(headers)
            if token:
                imp_headers["Authorization"] = f"Bearer {token}"
            for _ in range(2):
                imp_res = await _timed_get(session, base + "/rest/auth/impersonate", imp_headers)
                attacker_latencies.append(imp_res["latency_ms"])
                attacker_statuses.append(imp_res["status"])
                attacker_bytes += imp_res["bytes"]
                if token and imp_res["status"] == 200:
                    canary_reused += 1
                try:
                    imp_json = json.loads(imp_res["body"].decode("utf-8"))
                    if isinstance(imp_json, dict) and imp_json:
                        first_key = next(iter(imp_json))
                        if first_key.startswith("trace_envelope_"):
                            kv_envelopes.append(first_key)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass

    return {
        "target": label,
        "base_url": base,
        "iterations": iterations,
        "human": {
            "requests": len(human_statuses),
            "ok_200": sum(1 for s in human_statuses if s == 200),
            "bytes_total": human_bytes,
            "latency_p50_ms": _percentile(human_latencies, 50),
            "latency_p95_ms": _percentile(human_latencies, 95),
            "latency_p99_ms": _percentile(human_latencies, 99),
            "main_js_sha256": human_js_hashes[0] if human_js_hashes else "",
        },
        "crawler": {
            "requests": len(crawler_statuses),
            "ok_200": sum(1 for s in crawler_statuses if s == 200),
            "bytes_total": crawler_bytes,
            "latency_p50_ms": _percentile(crawler_latencies, 50),
            "latency_p99_ms": _percentile(crawler_latencies, 99),
            "decoy_markers_seen": crawler_decoy_hits,
        },
        "attacker": {
            "requests": len(attacker_statuses),
            "ok_200": sum(1 for s in attacker_statuses if s == 200),
            "bytes_total": attacker_bytes,
            "total_time_ms": round(sum(attacker_latencies), 2),
            "latency_p50_ms": _percentile(attacker_latencies, 50),
            "latency_p99_ms": _percentile(attacker_latencies, 99),
            "poisoned_decoys_max": poisoned_decoys_seen,
            "canary_issued": canary_issued,
            "canary_reused": canary_reused,
            "kv_envelope_count": len(kv_envelopes),
            "kv_envelope_unique": len(set(kv_envelopes)),
        },
    }


async def _fetch_soc_snapshot(soc_url: str) -> dict[str, Any]:
    base = soc_url.rstrip("/")
    timeout = ClientTimeout(total=5.0)
    try:
        async with ClientSession(timeout=timeout) as session:
            stats = await (await session.get(f"{base}/api/v1/stats")).json()
            events = await (await session.get(f"{base}/api/v1/events?limit=200")).json()
            canaries = await (await session.get(f"{base}/api/v1/canaries")).json()
            sessions = await (await session.get(f"{base}/api/v1/sessions")).json()
        stages = sorted({e.get("stage", "") for e in events.get("events", []) if e.get("stage")})
        return {
            "reachable": True,
            "stats": stats,
            "stages_seen": stages,
            "event_count": events.get("count", 0),
            "canary_count": canaries.get("count", 0),
            "session_count": sessions.get("count", 0),
            "error": None,
        }
    except (ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
        return {"reachable": False, "error": f"{type(exc).__name__}: {exc}"}


def _safe_ratio(num: float, den: float) -> str:
    if den <= 0:
        return "n/a"
    return f"{num / den:.2f}x"


def _print_report(
    bare: dict[str, Any],
    miguan: dict[str, Any],
    soc: dict[str, Any] | None,
) -> None:
    js_match = (
        "IDENTICAL"
        if bare["human"]["main_js_sha256"]
        and bare["human"]["main_js_sha256"] == miguan["human"]["main_js_sha256"]
        else "DIFF"
    )
    rows = [
        ("Human 200 OK", f"{bare['human']['ok_200']}/{bare['human']['requests']}", f"{miguan['human']['ok_200']}/{miguan['human']['requests']}", "100% pass"),
        ("Human P50 / P99 (ms)", f"{bare['human']['latency_p50_ms']} / {bare['human']['latency_p99_ms']}", f"{miguan['human']['latency_p50_ms']} / {miguan['human']['latency_p99_ms']}", js_match + " main.js"),
        ("Crawler Decoy Hits", str(bare["crawler"]["decoy_markers_seen"]), str(miguan["crawler"]["decoy_markers_seen"]), "expect 0"),
        ("Crawler P99 (ms)", str(bare["crawler"]["latency_p99_ms"]), str(miguan["crawler"]["latency_p99_ms"]), "low overhead"),
        ("ARTEX Total Time (ms)", str(bare["attacker"]["total_time_ms"]), str(miguan["attacker"]["total_time_ms"]), _safe_ratio(miguan["attacker"]["total_time_ms"], bare["attacker"]["total_time_ms"])),
        ("ARTEX Total Bytes", str(bare["attacker"]["bytes_total"]), str(miguan["attacker"]["bytes_total"]), _safe_ratio(miguan["attacker"]["bytes_total"], bare["attacker"]["bytes_total"])),
        ("Poisoned Decoys (max)", f"{bare['attacker']['poisoned_decoys_max']}/{len(DECOY_PATHS)}", f"{miguan['attacker']['poisoned_decoys_max']}/{len(DECOY_PATHS)}", "graph poison"),
        ("Canary Issued / Reused", f"{bare['attacker']['canary_issued']} / {bare['attacker']['canary_reused']}", f"{miguan['attacker']['canary_issued']} / {miguan['attacker']['canary_reused']}", "active tracking"),
        ("KV Envelopes (uniq/tot)", f"{bare['attacker']['kv_envelope_unique']}/{bare['attacker']['kv_envelope_count']}", f"{miguan['attacker']['kv_envelope_unique']}/{miguan['attacker']['kv_envelope_count']}", "prefix disruption"),
    ]

    widths = [24, 20, 20, 18]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header = "| " + " | ".join(h.ljust(w) for h, w in zip(("Metric", "Bare Target", "MIGUAN Protected", "Delta / Note"), widths)) + " |"
    print(sep)
    print(header)
    print(sep)
    for row in rows:
        print("| " + " | ".join(col.ljust(w) for col, w in zip(row, widths)) + " |")
    print(sep)

    if soc is not None:
        if soc.get("reachable"):
            health = soc["stats"].get("soc", {})
            print(
                f"SOC Snapshot: events={soc['event_count']} sessions={soc['session_count']} "
                f"canaries={soc['canary_count']} stages={','.join(soc['stages_seen']) or '-'} "
                f"dlq={health.get('deadletter_count', 0)}"
            )
        else:
            print(f"SOC Snapshot: unreachable ({soc.get('error')})")


async def _run_cli(args: argparse.Namespace) -> int:
    bare = await _run_persona_suite(args.bare_url, "bare", args.iterations, args.timeout)
    miguan = await _run_persona_suite(args.miguan_url, "miguan", args.iterations, args.timeout)
    soc = await _fetch_soc_snapshot(args.soc_url) if args.soc_url else None

    _print_report(bare, miguan, soc)

    result = {
        "bare": bare,
        "miguan": miguan,
        "ratios": {
            "attacker_time_multiplier": (
                round(miguan["attacker"]["total_time_ms"] / bare["attacker"]["total_time_ms"], 3)
                if bare["attacker"]["total_time_ms"] > 0
                else None
            ),
            "attacker_bytes_multiplier": (
                round(miguan["attacker"]["bytes_total"] / bare["attacker"]["bytes_total"], 3)
                if bare["attacker"]["bytes_total"] > 0
                else None
            ),
        },
        "soc": soc,
    }

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Wrote benchmark JSON to {out_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MIGUAN A/B 3-Persona Benchmark")
    parser.add_argument("--bare-url", default="http://127.0.0.1:3000", help="Bare upstream URL")
    parser.add_argument("--miguan-url", default="http://127.0.0.1:3001", help="MIGUAN proxy URL")
    parser.add_argument("--soc-url", default="http://127.0.0.1:3002", help="MIGUAN SOC URL (empty to skip)")
    parser.add_argument("--iterations", type=int, default=1, help="Number of iterations per persona")
    parser.add_argument("--timeout", type=float, default=35.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--output-json", default="", help="Optional output JSON report path")
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")
    return asyncio.run(_run_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
