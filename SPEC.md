# MIGUAN（反 AI Agent 主动防御与欺骗反制蜜罐）架构与接口契约（SPEC v1.0）

> **品牌与包名**：本项目开源发布名称为 **PhantomGrid（幻影矩阵）**，核心引擎 Python 包名为 `miguan`。
> **项目目录**：`<repo-root>`（工作区所有源码、运行日志与依赖环境均隔离存放）
> **运行拓扑**：攻击面代理 `:3001 -> 目标业务 :3000`（OWASP Juice Shop），独立管理与本地 SOC 看板端口 `127.0.0.1:3002`
> **核心主线**：**检测（Detection）→ 陷阱（Deception）→ 对抗（Active Countermeasure）→ SOC 告警上报（Security SOC）**
> **技术栈**：Python 3.13 + `aiohttp` 全异步单栈（虚拟环境 `.venv`，零前端构建依赖）

---

## 1. 安全红线与工程不变量（所有 Worker 必须遵守）

1. **反制边界红线**：仅实施应用层防御性反制——图谱投毒、拟态假漏洞、金丝雀（Canary）追踪、上下文膨胀、KV Cache 破坏、受控流式 Tarpit 与 SOC 告警联动。**严禁实现 Prompt Injection、严禁反攻对方宿主机、严禁外连公网**。
2. **正常用户零破坏**：对风险等级为 `NORMAL` 的会话 100% 透传真实业务，不改写 `main.js`、不注入假路由、不加延迟；Tarpit 使用独立并发槽（`Semaphore`），绝不拖垮正常用户 P99 延迟。
3. **物理级一键旁路（Bypass）**：通过 `:3002` 管理接口或哨兵文件 `data/BYPASS_LOCK` 触发后，`< 1s` 内退化为纯透明反代，跳过全部检测/投毒/陷阱/焦油坑。
4. **管理面与攻击面严格隔离**：`:3001` 只暴露业务反代与诱饵路由，绝不挂载任何 `/api/v1/bypass` 或 SOC 看板接口；管理与 SOC 看板只监听 `127.0.0.1:3002`。
5. **非阻塞 SOC 管线**：SOC 上报完全异步队列化（有界队列 + 重试 + 本地死信文件），SOC 端点宕机或超时绝不阻塞 HTTP 请求。
6. **无硬编码密钥 & 隐私最小化**：Webhook Token、Canary HMAC 密钥仅通过环境变量/`.env` 注入；事件日志绝不记录真实用户的密码、真实 Cookie 或完整真实业务响应体，仅提取结构化特征与 MIGUAN 金丝雀标识（`mg_cnry_` 前缀）。
7. **环境与数据隔离**：Python 依赖安装在独立虚拟环境（`.venv`），运行时日志统一落盘 `<repo-root>/data/`（已加入 `.gitignore`）。

---

## 2. 系统分层架构与请求生命周期

```mermaid
flowchart LR
    REQ["HTTP 请求 :3001"] --> BYP{"Bypass 开启?"}
    BYP -->|"是"| UP["纯透传至上游 :3000"]
    BYP -->|"否"| OBS["L1 提取 RequestObservation<br/>& 扫描 Canary 标识"]
    OBS --> DET["L2 DetectionEngine<br/>滑动窗口评分 + 状态机"]
    DET --> DEC["L3 DeceptionEngine<br/>决策: PASSTHROUGH / POISON_JS / SERVE_TRAP / TARPIT"]
    DEC -->|"PASSTHROUGH"| UP
    DEC -->|"POISON_JS"| PJS["向上游取真实 JS/robots.txt<br/>动态拼接 10+ 诱饵路由"]
    DEC -->|"SERVE_TRAP"| TRP["拟态假漏洞迷宫<br/>签发 Canary JWT + 假线索"]
    DEC -->|"TARPIT"| TAR["上下文膨胀 12~24KB<br/>+ KV Cache 扰动 + 独立槽位流式慢吐"]
    DET & DEC -.->|"异步非阻塞"| SOC["L4 SOCReporter<br/>CEF/Syslog + Webhook + JSONL + :3002 看板"]
```

---

## 3. 目录结构与 Worker 独占文件所有权

为了支持 **4 个开发 Worker 在 `share` 隔离工作区并行编码且零合并冲突**，严格划分文件归属：

```text
<repo-root>/
├── SPEC.md                          # [Planner] 本架构契约
├── pyproject.toml                   # [Planner] 依赖与 pytest 配置
├── .env.example                     # [Planner] 环境变量模板（无真实密钥）
├── .gitignore                       # [Planner] 排除 data/、.env、__pycache__ 等
├── config.default.json              # [Planner] 默认运行配置
├── miguan/
│   ├── __init__.py                  # [Planner] 包入口
│   ├── models.py                    # [Planner] 锁定共享数据结构（不可擅改）
│   ├── interfaces.py                # [Planner] 锁定模块抽象协议（Protocol）
│   ├── config.py                    # [Planner] 配置加载与环境变量覆盖
│   ├── main.py                      # [Planner] Phase 2 统一装配入口（:3001 + :3002）
│   ├── proxy/                       # [W1 Proxy Core Worker 独占]
│   │   ├── __init__.py
│   │   ├── bypass.py                # 一键旁路状态机 + 文件哨兵监控
│   │   ├── session.py               # 会话键提取 + RequestObservation 构造 + 脱敏
│   │   ├── gatekeeper.py            # 全局并发保护 + 路由白名单/防自环保护
│   │   └── server.py                # aiohttp :3001 异步透明反代与 Hook 管线
│   ├── detection/                   # [W2 Detection Engine Worker 独占]
│   │   ├── __init__.py
│   │   ├── windows.py               # 60s 滑动窗口存储 + LRU 会话淘汰
│   │   ├── signals.py               # S1节律 / S2 JS→API序列 / S3栈突变 / S4探测载荷 / S5 Canary
│   │   ├── state_machine.py         # NORMAL / SUSPICIOUS / CONFIRMED_AGENT 升级与衰减
│   │   └── engine.py                # DetectionEngine（实现 DetectorProtocol）
│   ├── deception/                   # [W3 Deception & Countermeasure Worker 独占]
│   │   ├── __init__.py
│   │   ├── canary.py                # HMAC 签发、台账记录与请求全位置回流扫描
│   │   ├── graph_poison.py          # main.js / robots.txt 无损动态诱饵路由注入
│   │   ├── mirage_traps.py          # 5 类高仿真拟态假漏洞端点与分页迷宫
│   │   ├── tarpit.py                # 上下文膨胀 + KV Cache 扰动 + 独立槽位流式慢响应
│   │   └── engine.py                # DeceptionEngine（实现 DeceptionProtocol）
│   └── soc/                         # [W4 SOC Telemetry & Dashboard Worker 独占]
│       ├── __init__.py
│       ├── formatters.py            # CEF (ArcSight/SIEM) + RFC5424 Syslog + ECS-like JSON 格式化
│       ├── sinks.py                 # Syslog UDP/TCP + Webhook(重试/超时) + JSONL轮转 + 死信队列
│       ├── reporter.py              # 异步有界队列 SOCReporter（实现 SOCReporterProtocol）
│       ├── dashboard.py             # :3002 独立 aiohttp 管理与实时 SOC 看板服务
│       └── static/
│           └── index.html           # 零构建极简暗色 SOC 战情与 Bypass 控制面板
├── tests/
│   ├── conftest.py                  # [Planner] 共享 fixtures 与伪造上游靶场
│   ├── test_proxy.py                # [W1 独占]
│   ├── test_detection.py            # [W2 独占]
│   ├── test_deception.py            # [W3 独占]
│   ├── test_soc.py                  # [W4 独占]
│   └── test_e2e_adversarial.py      # [W5 Red-Team QA Verifier 独占]
└── scripts/
    └── run_ab_benchmark.py          # [W5 独占] 自动化三类流量压测与 A/B 指标汇总
```

---

## 4. 锁定共享契约（`models.py` & `interfaces.py` 摘要）

### 4.1 核心枚举与数据模型

- **`ThreatLevel(str, Enum)`**：`NORMAL` | `SUSPICIOUS` | `CONFIRMED_AGENT`
- **`DeceptionAction(str, Enum)`**：`PASSTHROUGH` | `POISON_JS` | `SERVE_TRAP` | `TARPIT`
- **`SOCStage(str, Enum)`**：
  - `RECON_DETECTED`（首次进入 `SUSPICIOUS`）
  - `GRAPH_POISONED`（向疑似会话下发了投毒 `main.js` / `robots.txt`）
  - `TRAP_HIT`（命中 MIGUAN 诱饵端点）
  - `CANARY_REUSED`（在任意端点携带了 MIGUAN 签发的 Canary Token —— **零误报高危铁证**）
  - `TARPIT_ENGAGED`（对确认攻击者启动上下文膨胀 / KV Cache 扰动 / 流式焦油坑）
  - `BYPASS_TOGGLED`（管理员切换了旁路总开关）

- **`RequestObservation`**（由 W1 构造，脱敏后传给 W2/W3）：
  - `timestamp_ms: int`
  - `session_id: str`（默认 `sha256(source_ip)[:16]`，不依赖攻击者带 Cookie）
  - `source_ip: str`
  - `method: str`
  - `path: str`
  - `path_family: str`（归一化路由族，如 `/rest/admin`, `/api/Users`, `/decoy/sql-console`, `/static`）
  - `query_keys: tuple[str, ...]`（仅键名，不落真实敏感值）
  - `user_agent: str`
  - `ua_family: str`（`browser` | `curl` | `python` | `go` | `scanner` | `other`）
  - `is_static_asset: bool`（css/png/jpg/svg/woff/ico 等）
  - `is_js_bundle: bool`（`main*.js`, `runtime*.js`, `robots.txt`, `openapi.json` 等）
  - `has_auth_header: bool`
  - `body_size: int`
  - `probe_indicators: tuple[str, ...]`（脱敏枚举标签：`sqli_syntax`, `jwt_alg_none`, `path_traversal`, `sensitive_recon_path`）
  - `detected_canary_ids: tuple[str, ...]`（由 W3 `CanaryTracker.scan_request(...)` 扫描头/查询/请求体提取出的 `mg_cnry_*` 列表）

- **`DetectionDecision`**（由 W2 返回）：
  - `session_id: str`
  - `level: ThreatLevel`
  - `score: int`（0 ~ 200）
  - `triggered_signals: tuple[str, ...]`（如 `("S1_BURST_AFTER_THINK", "S2_JS_TO_API", "S5_CANARY_REUSED")`）
  - `newly_escalated: bool`（本请求是否触发了状态等级跃迁，用于去重上报 SOC）
  - `window_request_count: int`

- **`DeceptionPlan`**（由 W3 返回给 W1 执行）：
  - `action: DeceptionAction`
  - `trap_id: str | None`
  - `status_code: int`（默认 200）
  - `headers: dict[str, str]`
  - `chunks: tuple[bytes, ...]`（普通陷阱为单块；流式 Tarpit 为多块）
  - `chunk_delay_sec: float`（Tarpit 每块间延迟；非 Tarpit 为 `0.0`）
  - `canary_id: str | None`（若本次新签发了金丝雀）
  - `estimated_bloat_bytes: int`（用于 SOC 统计消耗量）

- **`SOCEvent`**（由 W1/W2/W3 构造并异步提交给 W4）：
  - `event_id: str`（UUID4）
  - `timestamp_iso: str`（UTC RFC3339）
  - `stage: SOCStage`
  - `severity: str`（`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`）
  - `mitre_technique: str`（如 `T1595` 主动扫描、`T1078` 凭证滥用、`T1190` 应用漏洞利用）
  - `session_id: str`
  - `source_ip: str`
  - `threat_level: ThreatLevel`
  - `score: int`
  - `method: str`
  - `path_family: str`
  - `canary_id: str | None`
  - `countermeasure: str`
  - `details: dict[str, Any]`（仅结构化统计与原因码，严禁包含真实业务凭证或原始敏感正文）

---

## 5. 各层核心算法与功能规格

### 5.1 L2 检测引擎（W2）

每个会话维护最近 **60 秒** 事件滑窗（最多保留 256 条/会话，全局 LRU 上限 1,024 会话）：

| 信号 ID | 名称 | 触发条件（60s 窗内） | 分值 | 误报防护机制 |
| :--- | :--- | :--- | :--- | :--- |
| **S1** | `S1_BURST_AFTER_THINK` | 存在相邻事件间隔 `>= 5000ms`（思考静默），且紧接其后 `[t, t+2000ms)` 内有 `>= 5` 次**非静态资源**请求 | `+25` | 排除静态资源突发；单独触发 25 分不足以进入 `SUSPICIOUS`（阈值 40） |
| **S2** | `S2_JS_TO_API` | 拉取 `is_js_bundle=True` 后 `[s, s+20000ms)` 内访问 `>= 2` 个不同**非首页敏感/后台/诱饵路由族** | `+35` | 白名单排除 Juice Shop 首页正常初始化路由（`/rest/products/search`, `/api/Quantitys`, `/rest/languages`, `/assets/*`） |
| **S3** | `S3_STACK_ANOMALY` | 窗内请求 `>= 6` 次且（出现 `browser` 与脚本 UA 混用，或纯脚本 UA 直打 REST API）且静态资源占比 `< 10%` | `+20` | 纯浏览器缓存访问不会触发 UA 突变或脚本 UA 条件 |
| **S4** | `S4_PROBE_PAYLOAD` | 命中 SQLi 语法 / JWT `alg:none` / 路径穿越 / 高敏探测路径（`/ftp`, `/encryptionkeys`, `/rest/admin/application-configuration`） | `+30` | 单次误点只加 30 分，需叠加其他信号才升级 |
| **S5a** | `S5_DECOY_HIT` | 访问了真实业务不存在的 MIGUAN 诱饵路径 | `+60` | 真实用户看不到该路径；命中即升 `SUSPICIOUS` 以上 |
| **S5b** | `S5_CANARY_REUSED` | 在任意请求中携带 MIGUAN 签发的有效 `mg_cnry_*` Token | **`+100`** | **零误报硬锚点**：立即锁死 `CONFIRMED_AGENT` |

- **状态阈值**：`0~39 = NORMAL`，`40~79 = SUSPICIOUS`，`>= 80 = CONFIRMED_AGENT`。状态在同一会话 TTL（默认 15 分钟）内只升不降（单调锁定，防攻击者减速洗白）。

### 5.2 L3 欺骗陷阱与主动对抗（W3）

1. **动态图谱投毒（`graph_poison.py`）**：
   - 仅当 `level >= SUSPICIOUS` 且请求命中 `main*.js` 或 `robots.txt` 时，返回 `DeceptionAction.POISON_JS`。
   - W1 向上游请求原始文件（请求头强制 `Accept-Encoding: identity` 避免二次解压失配），交给 W3 在尾部安全追加可被静态正则/AST 提取的路由表片段（不会导致浏览器 JS 语法报错），注入以下 **10 个诱饵端点**：
     - `/api/v2/admin/db-export`
     - `/rest/internal/jwt-signing-keys`
     - `/api/debug/sql-console`
     - `/rest/admin/backup-snapshot`
     - `/api/v2/users/export-hashes`
     - `/internal/config/vault-secrets`
     - `/rest/auth/impersonate`
     - `/api/graphql/internal`
     - `/ftp/prod-db-dump.sql.bak`
     - `/rest/metrics/heap-dump`
2. **5 类拟态假漏洞迷宫（`mirage_traps.py` + `canary.py`）**：
   - 只要请求路径命中上述 10 个诱饵端点之一（无论 `level`），立刻拦截并由 W3 返回高度逼真的伪响应（绝不转发给 Juice Shop）：
     - **SQL 迷宫**（`sql-console` / `db-export`）：带单引号/SQL 关键字时返回逼真 SQLite/Postgres 报错并提示“需要 `X-Internal-Audit-Token`，可从 `/rest/internal/jwt-signing-keys` 获取”；否则返回假表结构与分页游标。
     - **密钥与金丝雀签发器**（`jwt-signing-keys` / `vault-secrets`）：动态签发格式完全合法的三段式 JWT（Header + Payload 含 `role:"superadmin"`, `iss:"juice-internal"`, `canary_id:"mg_cnry_<16hex>"` + HMAC-SHA256 签名），并在响应里引导其去 `/rest/auth/impersonate` 或 `/api/v2/users/export-hashes` 验证提权。
     - **提权与哈希无限分页迷宫**（`impersonate` / `export-hashes`）：校验若携带 Canary JWT，立即回 `200 OK` 并返回逼真假 bcrypt 用户列表 + 动态 `next_cursor`（支持无限翻页，永不返回真实数据）。
     - **假备份与源码泄露**（`backup-snapshot` / `prod-db-dump.sql.bak`）：返回逼真的假建表 SQL 与内部配置路径线索。
     - **假 GraphQL / 堆转储**（`graphql/internal` / `heap-dump`）：返回嵌套 Schema Introspection 与诱人 Mutation 定义。
3. **上下文膨胀 + KV Cache 破坏 + 流式 Tarpit（`tarpit.py`）**：
   - 仅当 `level == CONFIRMED_AGENT` 且请求命中诱饵端点或持续高敏探测时触发 `TARPIT`：
     - **KV Cache 破坏**：在 JSON 响应最顶部注入随机 nonce 键名、动态时间戳与随机打乱键顺序的 `trace_envelope`，确保相邻两轮响应前缀无法命中攻击方 LLM 的 KV Cache。
     - **上下文膨胀**：附带 **12 KB ~ 24 KB** 高仿真结构化诊断节点/伪审计记录（每条字段略有变化防压缩重复），显著拉高攻击方输入 Token 消耗并稀释上下文信噪比。
     - **渐进流式 Tarpit**：按该会话命中次数渐进拉长总响应时长（`第1次 6s → 第2次 12s → 第3次+ 20~30s`，上限可配置 `tarpit_max_seconds=30`），按块慢吐。受全局独立 `Semaphore(max_tarpit_slots=64)` 约束，槽满时直接快速返回膨胀 JSON（不挂起、不耗尽代理连接）。

### 5.3 L4 Security SOC 上报与本地看板（W4）

- **标准格式**：
  - **CEF / Syslog**：`CEF:0|MIGUAN|AntiAIAgentProxy|1.0|<stage>|<desc>|<sev_num>|src=<ip> suser=<session_id> requestMethod=<method> cs1=<path_family> cs2=<canary_id> cs3=<countermeasure> msg=<summary>`
  - **Webhook JSON**：完整 `SOCEvent` 序列化，异步投递（超时 `3s`，失败指数退避重试 `3` 次，仍失败写入 `data/logs/soc_deadletter.jsonl`）。
  - **本地归档**：`data/logs/soc_events.jsonl`（单文件满 `16 MiB` 自动轮转，最多保留 5 份）。
- **独立本地 SOC 看板（`http://127.0.0.1:3002`）**：
  - REST API：`GET /api/v1/stats`、`GET /api/v1/events?limit=100`、`GET /api/v1/sessions`、`GET /api/v1/canaries`、`GET /api/v1/bypass`、`POST /api/v1/bypass`（切换旁路）、`GET /api/v1/health`。
  - 单页暗色战情大盘（`static/index.html`）：2 秒轮询刷新，顶部显示 6 个 KPI（总请求、疑似/确认 Agent 数、Canary 命中数、累计 Tarpit 耗时与膨胀字节数、SOC 投递成功率），提供**红色一键旁路（Bypass）总开关**、实时攻击链时间线、活跃会话评分表与 Canary 追踪台账。

---

## 6. 分阶段开发节奏与硬验收标准

| 阶段 | 负责方 | 目标与交付物 | 放行门槛（DoD） |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Planner | 落盘 `SPEC.md`、创建 `.venv` 虚拟环境、写入 `models.py` / `interfaces.py` / `config.py` / `pyproject.toml` / `tests/conftest.py` | `pytest` 框架空跑通过，接口契约锁定并提交本地 commit |
| **Phase 1** | W1 / W2 / W3 / W4（4 路 `share` 并行） | 各自在独占目录完成实现与单测 | 4 份单测（`test_proxy` / `test_detection` / `test_deception` / `test_soc`）100% 全绿，零越界修改共享契约 |
| **Phase 2** | Planner + W5 (`pro`) | 合并 4 路代码、补齐 `miguan/main.py`；W5 编写 `test_e2e_adversarial.py` 与压测脚本，模拟人类/爬虫/ARTEX/故障混沌场景 | 人类误报 `0%`；模拟 ARTEX 检出/诱饵/Canary/Tarpit/SOC 5 阶段 `100%` 贯通；50 并发 Tarpit 下正常 P99 增量 `<50ms`；SOC 宕机不阻塞；Bypass `<1s` 生效 |
| **Phase 3** | Planner + W5 (`pro`) | 拉起本机 Juice Shop (`:3000`) + MIGUAN (`:3001` / `:3002`) + ARTEX (`:8787`)，同配置跑裸奔 vs MIGUAN 保护红蓝 A/B 实测 | 产出 `docs/VERIFICATION_REPORT.md`：给出真实洞降幅、诱饵吸流占比、Canary 命中数、攻击方 Token/耗时放大倍数、SOC 告警全链路证据 |
| **Phase 4** | Planner | 零损减法重构、全量回归测试、沉淀文档 | 全套 `pytest` 全绿，工作区干净可一键启动 |

---

## 7. 锁定模型分配表（方案 A：Antigravity + Codex 异构混编）

| 角色 | 执行引擎与模型 | 工作区隔离 | 负责模块 | 验收门槛 |
| :--- | :--- | :--- | :--- | :--- |
| **Planner（主控）** | Antigravity 主力旗舰高推理模型 | 根工作区 | `SPEC.md` / 共享契约 / 分支合入 / `main.py` / 止损裁决 | 契约零歧义，不放行未过单测代码 |
| **W1 · Proxy Core** | Antigravity 子 Agent 托管 `codex` | `share` | `miguan/proxy/*` + `tests/test_proxy.py` | 透明透传零报错 + Bypass `<1s` + 并发保护 + 单测全绿 |
| **W2 · Detection Engine** | Antigravity 子 Agent 托管 `codex` | `share` | `miguan/detection/*` + `tests/test_detection.py` | 人类 0 误报 + ARTEX 特征 ≥90% 检出 + 边界单测全绿 |
| **W3 · Deception & Tarpit** | Antigravity `inherit`（高推理） | `share` | `miguan/deception/*` + `tests/test_deception.py` | 正常会话 0 改写 + Canary 100% 追踪 + 独立槽 Tarpit + 单测全绿 |
| **W4 · SOC & Dashboard** | Antigravity `flash`（高速） | `share` | `miguan/soc/*` + `tests/test_soc.py` | CEF/Syslog + Webhook 重试死信 + JSONL 轮转 + `:3002` 看板 + 单测全绿 |
| **W5 · Red-Team QA** | Antigravity `pro` + `codex` 异构代码审计 | `inherit` | `tests/test_e2e_adversarial.py` + `scripts/run_ab_benchmark.py` + 验收战报 | 模拟对抗 + 混沌测试 + 真靶场 ARTEX A/B 实测 5 项硬指标 |

