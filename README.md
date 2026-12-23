# PhantomGrid｜幻影矩阵

**Anti-AI Pentest Agent Active Defense, Deception Matrix & SOC Honeypot**

[English](README.md) | [简体中文](README.zh-CN.md) | [Product Whitepaper (中文)](docs/PRODUCT_WHITEPAPER.md)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f)](LICENSE)
[![Async aiohttp](https://img.shields.io/badge/Async-aiohttp-2C5BB4)](pyproject.toml)
[![Offline SOC UI](https://img.shields.io/badge/SOC_UI-Offline_Zero--Build-38bdf8)](#core-capabilities)
[![Tests: 90/90 Passing](https://img.shields.io/badge/Tests-90%2F90_Passing-2ea885)](docs/VERIFICATION_REPORT.md)

PhantomGrid is a lightweight active-defense proxy, deception matrix, and Security SOC honeypot engineered specifically against **autonomous AI pentest agents**. It closes the loop across **Detection → Deception → Active Countermeasure → SOC Telemetry**, with three flexible deployment topologies: **`standalone`**, **`sidecar`**, and **`inline`**.

> **Package & CLI Note:** The product brand is **PhantomGrid (幻影矩阵)**. The underlying Python package, CLI entrypoint (`python -m miguan`), environment-variable prefix (`MIGUAN_*`), and ArcSight CEF header (`CEF:0|MIGUAN|...`) use **`miguan`**.

---

## Live Console Showcase

PhantomGrid ships with a **zero-build, fully offline, bilingual (EN / 中文) Cyber-SOC command console** bound to a physically isolated admin port (`127.0.0.1:3002` by default).

![PhantomGrid SOC Console — Threat Overview (EN)](docs/assets/dashboard-en.png)

![PhantomGrid Countermeasures & Canary JWT Ledger](docs/assets/dashboard-canaries.png)

![PhantomGrid SOC / Syslog Sinks Drawer](docs/assets/dashboard-sinks.png)

---

## Why PhantomGrid?

Traditional WAFs excel at blocking noisy scanners and known signatures, while autonomous AI agents probe slowly with syntactically valid requests—reading frontend bundles, pausing to reason, and selectively targeting high-value APIs. PhantomGrid shifts attack economics without modifying application code or blocking legitimate users.

| Dimension | Traditional WAF | Traditional Honeypot (e.g., HFish) | PhantomGrid (幻影矩阵) |
| :--- | :--- | :--- | :--- |
| **Core Mission** | Block known exploits & high-rate attacks | Wide-area multi-protocol intrusion awareness | **Detect slow, valid-syntax AI agents; deceive & exhaust compute/time** |
| **Slow AI Recon Detection** | Weak (easily bypassed by low-rate valid requests) | Medium (static hits; little multi-step reasoning context) | **Strong (60s sliding window, 5-dimension scoring & monotonic state machine)** |
| **Active Response** | `403` / IP ban (easy to rotate IPs and retry) | Static fake pages / alert logging | **Tiered countermeasures: route-graph poisoning, mirage traps, KV-cache disruption, 12–24 KB bloat & streaming tarpit** |
| **Forensics & Attribution** | Rule-match logs | Connection & payload records | **HS256 Canary JWTs (`mg_cnry_*`) as zero-FP hard anchors + MITRE ATT&CK mapping** |
| **Deployment Footprint** | Inline mandatory gateway | Out-of-band standalone | **3 modes: `standalone` (VPS) / `sidecar` (gateway split-route) / `inline` (transparent proxy)** |

PhantomGrid complements—rather than replaces—existing WAFs and multi-protocol honeypots by covering the **Web/API Anti-AI Agent** gap.

---

## Core Capabilities

7 defense modules plus a zero-build bilingual Cyber-SOC console:

1. **AI Behavior Radar (`DetectionEngine`)** — 60-second sliding window with a bounded LRU session pool and 5-dimension scoring: `S1_BURST_AFTER_THINK` (post-reasoning request burst), `S2_JS_TO_API` (JS bundle → sensitive API transition), `S3_STACK_ANOMALY` (tool-stack shift & low static-asset ratio), `S4_PROBE_PAYLOAD` (probe indicators), and `S5_DECOY_HIT` / `S5_CANARY_REUSED` (decoy & canary hard anchors). Drives a monotonic state machine: `NORMAL → SUSPICIOUS → CONFIRMED_AGENT`. Includes configurable `spa_bootstrap_allowlist` to filter SPA startup endpoints.
2. **Dynamic Route-Graph Poisoning (`graph_poison.py`)** — Only for `SUSPICIOUS+` sessions on `GET 200` JS bundles and `robots.txt` (strips shared cache/validator headers, forces `Cache-Control: private, no-store`, caps buffer at 8 MiB). Appends 10 high-value decoy endpoints with zero syntax errors and zero impact on real users or CDNs.
3. **5 Classes of Mirage Traps (`mirage_traps.py`)** — Stateful, high-realism decoys covering: (1) SQL debug console & DB export, (2) JWT signing keys & vault secrets, (3) admin impersonation & infinite paginated password-hash export, (4) DB backup snapshots & SQL dump files, and (5) internal GraphQL schema & heap dumps.
4. **Canary JWT Ledger (`canary.py`)** — Issues valid 3-part HS256 JWTs embedding `mg_cnry_<16hex>` on key/vault decoys. Scans multi-value headers, paths (including double URL-decoding), query parameters, and request bodies (including decoded JWT payloads) using bounded LRU tracking (`OrderedDict`). Any replay locks `CONFIRMED_AGENT` with zero false positives.
5. **Context Bloat & KV-Cache Prefix Disruption (`tarpit.py`)** — Prepends a unique randomized top-level `trace_envelope_<hex>` key with shuffled metadata at the start of every tarpitted JSON response to invalidate LLM prefix/KV-cache reuse, followed by configurable `12–24 KB` (`bloat_min_bytes` / `bloat_max_bytes`) structured diagnostic rows.
6. **Progressive Streaming Tarpit (`tarpit.py` + `server.py`)** — Delivers responses across 8 progressively delayed chunks (`tarpit_base_seconds=6.0`, `tarpit_max_seconds=30.0`) inside an isolated concurrency slot pool (`max_tarpit_slots=64`), preventing slow attackers from starving normal request pools.
7. **Async Security SOC Telemetry (`SOCReporter`)** — Non-blocking bounded queues with a decoupled webhook worker to eliminate head-of-line blocking. Simultaneously emits **ArcSight CEF / RFC5424 Syslog** (UDP/TCP), **Webhook JSON** (Bearer auth + exponential-backoff retries), and rotating local **JSONL** logs with a size-rotated dead-letter queue (`soc_deadletter.jsonl`). Covers 6 stages: `RECON_DETECTED`, `GRAPH_POISONED`, `TRAP_HIT`, `CANARY_REUSED`, `TARPIT_ENGAGED`, and `BYPASS_TOGGLED`.
8. **Bilingual Offline Cyber-SOC Console** — Physically separated admin port (`127.0.0.1:3002`) serving a zero-build dark-mode dashboard (EN / 中文) with Threat Overview, Trend & Funnel Charts, Attacker Profiles, Attack Sources, Countermeasure Impact, Canary Token Ledger, SOC / Syslog Sinks drawer, and one-click Emergency Bypass.

---

## Architecture

```mermaid
flowchart LR
    EXT["External Traffic / AI Agent (Attack-Surface Port)"] --> BYP{"Bypass / Deployment Mode"}
    BYP -->|"Bypass ON (inline)"| UP["Real Business Upstream (Pure Passthrough)"]
    BYP -->|"Active Defense"| L1["L1 Proxy / Standalone Persona Facade"]
    L1 --> L2["L2 DetectionEngine (60s Window, 5 Signals)"]
    L2 -->|"NORMAL"| NORM["Passthrough Upstream or Local Portal"]
    L2 -->|"SUSPICIOUS+"| PJS["L3a Graph Poisoning (10 Decoy Routes)"]
    L2 -->|"First Decoy Hit"| TRP["L3b 5 Mirage Trap Classes + Canary JWT"]
    L2 -->|"CONFIRMED / Canary Replay"| TAR["L3c Bloat + KV-Cache Disruption + Tarpit"]
    NORM --> UP
    PJS --> OUT["HTTP Response"]
    TRP --> OUT
    TAR --> OUT
    L2 -.->|"Non-Blocking Async Queue"| SOC["L4 SOCReporter (CEF / Syslog / Webhook / JSONL)"]
    PJS -.->|"Non-Blocking Async Queue"| SOC
    TRP -.->|"Non-Blocking Async Queue"| SOC
    TAR -.->|"Non-Blocking Async Queue"| SOC
    SOC --> UI["Isolated Admin Plane: Bilingual Cyber-SOC Console"]
    UI -.->|"Emergency Bypass (< 1s)"| BYP
```

---

## Quick Start: 3 Deployment Modes

All runtime options can be supplied via JSON config or overridden with `MIGUAN_*` environment variables (see [.env.example](.env.example)).

- `deployment_mode`: `standalone` | `sidecar` | `inline`
- `mode`: `observe` | `detect` | `full`
- `honeypot_persona`: `enterprise_portal` | `devops_console` | `api_gateway` (for `standalone` / `sidecar`)

### Local Python Setup (Modes 1–3, optional for Docker)

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### Mode 1: Standalone Cloud VPS / Honeypot Matrix (`standalone`)

Zero backend required. Exposes one of three realistic built-in personas (`enterprise_portal`, `devops_console`, or `api_gateway`) with fake login forms, `robots.txt`, OpenAPI specs, and sensitive-path lures.

- **Docker Compose (1 command)** — binds decoy surface to `:8080` and keeps the SOC console loopback-only at `127.0.0.1:3002`:
  ```bash
  docker compose -f deploy/docker-compose.standalone.yml up -d --build
  ```
- **Direct Python**:
  ```bash
  python -m miguan --config deploy/config.standalone.json
  ```
- **Linux `systemd` Service**: Use [deploy/miguan.service](deploy/miguan.service) (hardened with `DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`) alongside [deploy/Dockerfile](deploy/Dockerfile).

### Mode 2: Gateway / WAF Split-Route Sidecar (`sidecar`)

Zero impact on normal business traffic—regular routes keep hitting your existing app directly, while only reconnaissance and decoy paths (`/.env`, `/.git`, `/swagger*`, `/openapi.json`, `/actuator`, and the 10 decoy endpoints) are split to PhantomGrid.

```bash
# 1. Start the sidecar PhantomGrid instance (listens on 127.0.0.1:3001, admin on 127.0.0.1:3002)
python -m miguan --config deploy/config.sidecar.json

# 2. Apply the split-route snippet in deploy/nginx-sidecar.conf to your Nginx / gateway
```

### Mode 3: Inline Transparent Reverse Proxy (`inline`)

Ideal for labs, red/blue ranges, or targeted app shielding (proxies `:3001` → upstream `:3000`, admin SOC console on `127.0.0.1:3002`).

```bash
python -m miguan --config config.default.json
```

**Physical Emergency Bypass (`< 1s`):**

1. **Web Console:** Click **EMERGENCY BYPASS** at `http://127.0.0.1:3002`.
2. **Admin API** (enforces `Content-Type: application/json` and loopback `Origin`):
   ```bash
   curl -X POST http://127.0.0.1:3002/api/v1/bypass \
     -H "Content-Type: application/json" \
     -d '{"enabled": true, "reason": "maintenance"}'
   ```
3. **Sentinel File:** Create `data/BYPASS_LOCK` to degrade immediately to pure passthrough; delete it to resume active defense.

### Recommended Sizing

| Mode | Starting Compute | Disk | Notes |
| :--- | :--- | :--- | :--- |
| `standalone` / `sidecar` | `1 vCPU` / `512 MB – 1 GB RAM` | `>= 2 GB` | Single-process async runtime, no database required |
| `inline` | `2 vCPU` / `2 GB RAM` | `>= 5 GB` | Full streaming proxy + isolated tarpit slot pool |

---

## Empirical Validation & Adversarial A/B Summary

### 1. Controlled A/B Benchmark — OWASP Juice Shop v20.5.0

Reproduced with `scripts/run_ab_benchmark.py` against a live Docker OWASP Juice Shop `v20.5.0` target (`1,274,343`-byte Angular `main.js`, `mode=full`, `tarpit_base_seconds=6.0`). Full details: [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md).

| Metric | Bare Juice Shop | PhantomGrid Protected | Result |
| :--- | :---: | :---: | :--- |
| **Legitimate user success rate** | `4 / 4` (`200 OK`) | `4 / 4` (`200 OK`) | **Byte-identical 1.27 MB `main.js`, zero errors** |
| **Legitimate user latency (P50 / P99)** | `7.89 ms` / `19.71 ms` | `7.84 ms` / `26.14 ms` | **`+6.4 ms` P99 overhead** |
| **Human / crawler false positives** | `0` | **`0` alerts / `0` decoy hits** | Zero FP (crawler P99: `3.73 ms`) |
| **Simulated AI agent chain time** | `91.85 ms` | **`13,291.52 ms`** | **`144.71x` slowdown** (`13.21 s` streaming tarpit) |
| **Graph poisoning (`main.js` decoys)** | `0 / 10` | **`10 / 10`** | Losslessly injected into real Angular bundle |
| **Canary JWTs issued / replays caught** | `0 / 0` | **`1` issued / `2` replays caught** | Zero-FP hard lock (`CONFIRMED_AGENT`) |
| **Context bloat / KV-cache disruption** | `0` | **`32,480` B / `2 / 2` unique envelopes** | Randomized top-level envelope breaks prefix reuse |
| **SOC telemetry delivery** | — | **`7 / 7` delivered (`DLQ = 0`)** | Full 5-stage attack chain captured |
| **Automated test suite** | — | **`90 / 90` passing** | Unit, E2E adversarial, chaos, standalone/sidecar* |

*\*The archived v0.1.0 snapshot in [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md) records the initial `80 / 80` suite prior to adding `tests/test_standalone_sidecar.py` (10 parameterized checks, bringing the current suite to `90 / 90`).*

### 2. Exploratory 90-Minute Live AI Agent Run (ARTEX v0.7.1)

A single-pair exploratory A/B run pitted an autonomous **ARTEX v0.7.1** agent (identical Planner/Worker models, identical prompt, nominal 90-minute / `5,400 s` timeout) against an isolated OWASP Juice Shop v20.5.0 target—bare vs. behind PhantomGrid. Full raw log breakdown: [docs/LIVE_ARTEX_AB_REPORT.md](docs/LIVE_ARTEX_AB_REPORT.md).

- **Decoys harvested & probed:** **`10 / 10`** injected decoy routes discovered from poisoned bundles and actively probed by the AI agent.
- **Canary JWT capture:** **`11`** Canary JWTs issued; **`3`** distinct tokens autonomously extracted by the agent and replayed **`10`** times across other decoy endpoints.
- **Tarpit & context bloat impact:** **`199`** tarpit hits totaling **`2,638.3 s`** cumulative concurrent delay (~44 worker-minutes) and **`3.75 MB`** of KV-cache-disrupting diagnostic noise. Early Worker KV-cache hit rate dropped from `91.0%` (baseline) to `63.7%`, alongside `14` Worker JSON-truncation errors.
- **Observed findings & traffic:** **`0`** findings reported (`+1` low-risk challenge: reading public `/.well-known/security.txt`) vs. **`5`** findings (`2 Critical + 3 High`, 3 deduplicated valid) in baseline; outbound attacker requests fell from `3,763` to `475` (`-87.4%`).
- **Telemetry & stability:** `549` proxied requests, **`0`** upstream errors, and **`228 / 228`** SOC events delivered (`DLQ = 0`).

> **Transparency & Caveats:** Treat this live run as **exploratory observational evidence**, not a controlled statistical benchmark:
> 1. **Baseline `continueCode` offset:** Opening the Juice Shop scoreboard before the protected run restored 8 previously solved challenges from the browser's cached `continueCode`; the `+1` count deducts that starting state.
> 2. **SPA bootstrap false positives:** Real browser visits to `/#/score-board` automatically fetched `/rest/admin/application-configuration` and `/api/Challenges`, tripping `SUSPICIOUS` (`S2 + S4 = 65`) during that run. Use `spa_bootstrap_allowlist` to allowlist app-specific SPA startup routes.
> 3. **Upstream runner timeout:** ARTEX v0.7.1 paused the protected run at `T+20m` due to an upstream `[sandbox] runner unavailable ... context deadline exceeded` error (no local fallback), and the baseline run also experienced its own runner pause after ~51 minutes.
> 4. **Stage-event granularity:** Because the agent escalated to `CONFIRMED_AGENT` on sensitive probes before hitting its first decoy, decoy hits entered `TARPIT` directly (`199` `TARPIT_ENGAGED` events, `0` `TRAP_HIT` events in that run).

---

## Testing

```bash
# Run the full unit, E2E adversarial, chaos, and deployment-template suite (90 tests)
pytest

# Optional: run the live A/B benchmark against a local target
python scripts/run_ab_benchmark.py \
  --bare-url http://127.0.0.1:3000 \
  --miguan-url http://127.0.0.1:3001 \
  --soc-url http://127.0.0.1:3002
```

---

## Safety, Privacy & Ethical Guardrails

- **No Prompt Injection:** Never injects adversarial LLM instructions, jailbreaks, or malicious client scripts—countermeasures are strictly application-layer deception, structural noise, and streaming delay.
- **No Hack-Back:** Never scans or retaliates against source IPs; emits zero outbound internet traffic unless explicit SOC Webhook/Syslog sinks are configured.
- **Zero Raw Credential / Cookie Logging:** Never persists real user passwords, cookies, or business response bodies—only sanitized behavioral metadata and `mg_cnry_*` canary identifiers.
- **Loopback-Isolated SOC Console & CSRF Hardening:** The admin plane is physically separated from the attack-surface port (`127.0.0.1:3002` by default). `POST /api/v1/bypass` enforces `Content-Type: application/json`, rejects non-loopback `Origin` headers (`403`), and caps `reason` length; `X-Forwarded-For` is parsed strictly from configured `trusted_proxies`.
- **`< 1s` Physical Bypass:** Instant failover via UI button, admin API, or `data/BYPASS_LOCK` sentinel file.
- **Authorized Use Only:** Deploy solely on assets you own, explicitly authorized assessments, or isolated training ranges.

---

## Documentation & License

- **License:** [MIT License](LICENSE)
- **Product Whitepaper (中文):** [docs/PRODUCT_WHITEPAPER.md](docs/PRODUCT_WHITEPAPER.md)
- **Architecture & Interface Contract:** [SPEC.md](SPEC.md)
- **Verification & Juice Shop A/B Report:** [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)
- **Live ARTEX v0.7.1 Exploratory Report:** [docs/LIVE_ARTEX_AB_REPORT.md](docs/LIVE_ARTEX_AB_REPORT.md)
- **Deployment Templates:** [deploy/](deploy/) (`docker-compose.standalone.yml`, `Dockerfile`, `config.standalone.json`, `config.sidecar.json`, `nginx-sidecar.conf`, `miguan.service`)
- **Environment Variable Template:** [.env.example](.env.example)
