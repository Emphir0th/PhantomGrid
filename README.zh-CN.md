# PhantomGrid｜幻影矩阵

**面向自主 AI 渗透智能体的主动欺骗反制与安全战情蜜罐**

[English](README.md) | [简体中文](README.zh-CN.md) | [Product Whitepaper (中文)](docs/PRODUCT_WHITEPAPER.md)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f)](LICENSE)
[![Async aiohttp](https://img.shields.io/badge/Async-aiohttp-2C5BB4)](pyproject.toml)
[![Offline SOC UI](https://img.shields.io/badge/SOC_UI-Offline_Zero--Build-38bdf8)](#核心能力)
[![Tests: 90/90 Passing](https://img.shields.io/badge/Tests-90%2F90_Passing-2ea885)](docs/VERIFICATION_REPORT.md)

PhantomGrid（幻影矩阵）是一款面向 **自主 AI 渗透智能体（Autonomous AI Pentest Agents）** 的轻量级主动防御代理、欺骗矩阵与 Security SOC 蜜罐。它构建 **检测（Detection）→ 陷阱（Deception）→ 对抗（Active Countermeasure）→ SOC 告警上报** 四段闭环，支持 **`standalone` / `sidecar` / `inline`** 三种灵活部署模式。

> **包名与 CLI 说明**：产品官方品牌名为 **PhantomGrid｜幻影矩阵**；底层 Python 引擎包、CLI 入口（`python -m miguan`）、环境变量前缀（`MIGUAN_*`）与 ArcSight CEF 日志头（`CEF:0|MIGUAN|...`）统一使用 **`miguan`**。

---

## 战情控制台实景预览

PhantomGrid 内置 **零构建、全离线、中英双语 Cyber-SOC 控制台**，默认绑定于与攻击面物理隔离的本地回环管理端口（`127.0.0.1:3002`）。

![PhantomGrid 幻影矩阵 — 威胁态势总览（中文）](docs/assets/dashboard-zh.png)

![PhantomGrid 幻影矩阵 — 反制成果与金丝雀台账](docs/assets/dashboard-canaries.png)

![PhantomGrid 幻影矩阵 — SOC / Syslog 上报通道](docs/assets/dashboard-sinks.png)

---

## 为什么选择 PhantomGrid？

传统 WAF 擅长阻断高频扫描与已知漏洞签名，而自主 AI 渗透智能体倾向于以低频、合法语法慢速探测——解析前端 JS 包、停顿推理、再精准命中高价值 API。PhantomGrid 在不修改业务代码、不影响正常用户的前提下，彻底改写攻击成本与收益比。

| 维度 | 传统 WAF | 传统蜜罐（如 HFish） | PhantomGrid（幻影矩阵） |
| :--- | :--- | :--- | :--- |
| **核心定位** | 阻断已知漏洞与高频攻击 | 广域诱捕多协议扫描与失陷感知 | **识别慢速合法语法的 AI Agent，实施认知诱骗与算力耗损** |
| **慢速 AI 踩点检测** | 弱（易被低频合法请求绕过） | 中（静态命中为主，难区分多步推理） | **强（60s 滑窗 5 维行为评分 + 单调状态机）** |
| **响应与反制方式** | `403` / 封 IP（易换 IP 重试） | 固定仿真页面 / 告警记录 | **分级动态反制：图谱投毒、拟态迷宫、KV Cache 扰动、12–24 KB 膨胀与流式焦油坑** |
| **溯源取证** | 规则命中日志 | 连接与载荷记录 | **HS256 金丝雀 JWT（`mg_cnry_*`）零误报硬锚点 + MITRE ATT&CK 映射** |
| **部署侵入性** | 强制串联入口 | 旁路独立部署 | **三模可选：`standalone`（独立 VPS）/ `sidecar`（网关分流）/ `inline`（透明反代）** |

PhantomGrid 与现有 WAF 及传统多协议蜜罐互补共存，专门补齐 Web/API 场景下的 **Anti-AI Agent** 防线。

---

## 核心能力

7 大防御引擎模块 + 零构建双语离线 Cyber-SOC 控制台：

1. **AI 行为雷达（`DetectionEngine`）**：60 秒滑动窗口 + 有界 LRU 会话池，综合 5 维信号：`S1_BURST_AFTER_THINK`（思考后脉冲）、`S2_JS_TO_API`（JS 包→敏感 API 序列）、`S3_STACK_ANOMALY`（工具栈突变与低静态资源比）、`S4_PROBE_PAYLOAD`（探测载荷特征）、`S5_DECOY_HIT` / `S5_CANARY_REUSED`（诱饵与金丝雀硬锚点），驱动单调状态机 `NORMAL → SUSPICIOUS → CONFIRMED_AGENT`。支持通过 `spa_bootstrap_allowlist` 放行真实 SPA 启动接口。
2. **动态图谱投毒（`graph_poison.py`）**：仅对 `SUSPICIOUS+` 会话的 `GET 200` JS 包与 `robots.txt` 无损改写（剥离共享缓存与校验头、强制 `Cache-Control: private, no-store`、设置 8 MiB 缓冲上限），动态注入 10 个高诱惑虚假端点，绝不污染正常用户或 CDN。
3. **5 类拟态假漏洞迷宫（`mirage_traps.py`）**：有状态高仿真诱饵覆盖：（1）SQL 调试控制台与数据库导出，（2）JWT 签名密钥与保险库配置，（3）管理员身份模拟与无限分页密码哈希导出，（4）数据库备份快照与 SQL 转储文件，（5）内部 GraphQL Schema 与堆转储接口。
4. **金丝雀追踪台账（`canary.py`）**：在密钥/保险库诱饵签发合法三段式 HS256 JWT（内嵌 `mg_cnry_<16hex>`）；全位置扫描多值请求头、路径（含二次 URL 解码）、查询参数与请求正文（含 JWT Payload 解码），并采用 `OrderedDict` LRU 有界存储。一旦回流即零误报锁定 `CONFIRMED_AGENT`。
5. **上下文膨胀与 KV Cache 前缀破坏（`tarpit.py`）**：在受拖慢 JSON 响应最顶部注入唯一随机键名、乱序字段的 `trace_envelope_<hex>`，直接打碎攻击方 LLM 前缀/KV Cache 复用，并附加可配置的 `12–24 KB`（`bloat_min_bytes` / `bloat_max_bytes`）结构化诊断记录。
6. **渐进式流式焦油坑（`tarpit.py` + `server.py`）**：8 块分片渐进慢速流式返回（默认基准 `tarpit_base_seconds=6.0`、上限 `tarpit_max_seconds=30.0`），使用独立并发槽位池隔离（`max_tarpit_slots=64`），确保慢速攻击绝不挤占正常流量连接池。
7. **Security SOC 异步上报（`SOCReporter`）**：非阻塞有界队列并拆出独立 Webhook Worker 消除队头阻塞，同步输出 **ArcSight CEF / RFC5424 Syslog**（UDP/TCP）、带 Bearer 鉴权与指数退避重试的 **Webhook JSON**、以及带大小轮转与死信队列（`soc_deadletter.jsonl`）的本地 **JSONL** 日志；覆盖 6 类阶段事件：`RECON_DETECTED`、`GRAPH_POISONED`、`TRAP_HIT`、`CANARY_REUSED`、`TARPIT_ENGAGED`、`BYPASS_TOGGLED`。
8. **双语离线 Cyber-SOC 控制台**：管理面与攻击面双端口物理隔离（默认 `127.0.0.1:3002`），零构建暗色战情大盘（中文 / EN 实时切换），包含威胁总览、趋势与转化漏斗、攻击者画像、攻击来源、反制消耗、金丝雀台账、SOC / Syslog 上报通道抽屉及紧急旁路开关。

---

## 架构概览

```mermaid
flowchart LR
    EXT["外部流量 / AI Agent (攻击面端口)"] --> BYP{"Bypass / 部署模式路由"}
    BYP -->|"Bypass 开启 (inline)"| UP["真实业务上游 (纯透传)"]
    BYP -->|"主动防御态"| L1["L1 反向代理 / 独立拟真门面"]
    L1 --> L2["L2 DetectionEngine (60s 滑窗 5 维评分)"]
    L2 -->|"NORMAL"| NORM["直通上游或内置拟真门户"]
    L2 -->|"SUSPICIOUS+"| PJS["L3a 图谱投毒 (10 诱饵路由)"]
    L2 -->|"首次命中诱饵"| TRP["L3b 5 类拟态迷宫 + Canary JWT"]
    L2 -->|"CONFIRMED / 金丝雀回流"| TAR["L3c 上下文膨胀 + KV Cache 扰动 + 流式焦油坑"]
    NORM --> UP
    PJS --> OUT["HTTP 响应"]
    TRP --> OUT
    TAR --> OUT
    L2 -.->|"非阻塞异步队列"| SOC["L4 SOCReporter (CEF / Syslog / Webhook / JSONL)"]
    PJS -.->|"非阻塞异步队列"| SOC
    TRP -.->|"非阻塞异步队列"| SOC
    TAR -.->|"非阻塞异步队列"| SOC
    SOC --> UI["隔离管理面: 双语 Cyber-SOC 控制台"]
    UI -.->|"紧急旁路 (< 1s)"| BYP
```

---

## 快速开始：三大部署模式

所有配置均可通过 JSON 文件设定，也支持使用 `MIGUAN_*` 环境变量覆盖（详见 [.env.example](.env.example)）：

- `deployment_mode`：`standalone` | `sidecar` | `inline`
- `mode`：`observe` | `detect` | `full`
- `honeypot_persona`：`enterprise_portal` | `devops_console` | `api_gateway`（用于 `standalone` / `sidecar`）

### 本地 Python 环境准备（使用 Docker 可跳过）

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### 模式 1：`standalone` — 独立云主机 / 蜜罐矩阵（零业务依赖）

无需真实后端服务，内置 `enterprise_portal`、`devops_console`、`api_gateway` 三种逼真门面，含伪造登录页、`robots.txt`、OpenAPI 清单与敏感路径线索。

- **Docker Compose 一键部署**（诱饵端口 `:8080`，SOC 控制台仅绑定宿主机回环 `127.0.0.1:3002`）：
  ```bash
  docker compose -f deploy/docker-compose.standalone.yml up -d --build
  ```
- **Python 直接启动**：
  ```bash
  python -m miguan --config deploy/config.standalone.json
  ```
- **Linux `systemd` 服务托管**：配合 [deploy/miguan.service](deploy/miguan.service)（默认启用 `DynamicUser=yes`、`NoNewPrivileges=yes`、`ProtectSystem=strict`）与 [deploy/Dockerfile](deploy/Dockerfile) 使用。

### 模式 2：`sidecar` — 网关 / WAF 旁路分流（生产业务零影响）

正常业务流量 100% 直连原应用（零性能损耗、零单点故障）；仅将 `/.env`、`/.git`、`/swagger*`、`/openapi.json`、`/actuator` 及 10 个诱饵路径分流至旁路 PhantomGrid。

```bash
# 1. 启动旁路 PhantomGrid 实例（攻击面 127.0.0.1:3001，管理面 127.0.0.1:3002）
python -m miguan --config deploy/config.sidecar.json

# 2. 参考 deploy/nginx-sidecar.conf 在现有 Nginx 或 API 网关中配置分流规则
```

### 模式 3：`inline` — 透明前置反代（靶场验证 / 专项护航）

透明接管目标 Web 应用入口（如 `:3001` → 上游 `:3000`，隔离管理面 `127.0.0.1:3002`）。

```bash
python -m miguan --config config.default.json
```

**物理级紧急旁路（Emergency Bypass，`< 1s`）：**

1. **控制台开关**：访问 `http://127.0.0.1:3002` 点击 **EMERGENCY BYPASS**；
2. **管理 API**（强制校验 `Content-Type: application/json` 与回环 `Origin`）：
   ```bash
   curl -X POST http://127.0.0.1:3002/api/v1/bypass \
     -H "Content-Type: application/json" \
     -d '{"enabled": true, "reason": "maintenance"}'
   ```
3. **哨兵文件**：创建 `data/BYPASS_LOCK` 立即退化为纯透传反代，删除即恢复。

### 推荐起步资源规格

| 模式 | 推荐配置 | 磁盘 | 说明 |
| :--- | :--- | :--- | :--- |
| `standalone` / `sidecar` | `1 vCPU` / `512 MB – 1 GB RAM` | `>= 2 GB` | 轻量单进程异步架构，无数据库依赖 |
| `inline` | `2 vCPU` / `2 GB RAM` | `>= 5 GB` | 含全流量流式代理与独立焦油坑槽位池 |

---

## 实测验证与红蓝 A/B 对抗摘要

### 1. 受控 A/B 基准测试 — OWASP Juice Shop v20.5.0

使用 `scripts/run_ab_benchmark.py` 对本地 Docker 部署的真实 OWASP Juice Shop `v20.5.0`（Angular 生产包 `main.js` = `1,274,343` 字节，`mode=full`，`tarpit_base_seconds=6.0`）进行对照实测。完整报告：[docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)。

| 核心指标 | 裸奔 Juice Shop | PhantomGrid 保护 | 实测结果 |
| :--- | :---: | :---: | :--- |
| **正常用户请求成功率** | `4 / 4`（`200 OK`） | `4 / 4`（`200 OK`） | **1.27 MB `main.js` 逐字节一致，零报错** |
| **正常用户延迟（P50 / P99）** | `7.89 ms` / `19.71 ms` | `7.84 ms` / `26.14 ms` | **P99 仅增 `+6.4 ms`** |
| **正常用户 / 爬虫误报** | `0` | **`0` 告警 / `0` 诱饵命中** | 零误报（爬虫 P99：`3.73 ms`） |
| **模拟 AI 攻击链总耗时** | `91.85 ms` | **`13,291.52 ms`** | **拖慢 `144.71x`**（渐进流式焦油坑 `13.21 s`） |
| **图谱投毒（`main.js` 诱饵）** | `0 / 10` | **`10 / 10`** | 无损注入真实 Angular 生产包 |
| **金丝雀 JWT 签发 / 回流捕获** | `0 / 0` | **`1` 签发 / `2` 次回流捕获** | 零误报锁定 `CONFIRMED_AGENT` |
| **上下文膨胀与 KV Cache 扰动** | `0` | **`32,480` 字节 / `2 / 2` 唯一信封** | 顶部随机键名打碎前缀缓存复用 |
| **SOC 事件上报送达** | — | **`7 / 7` 送达（`DLQ = 0`）** | 完整覆盖 5 阶段攻击链 |
| **自动化回归测试套件** | — | **`90 / 90` 全部通过** | 单元、E2E 对抗、混沌及部署模板测试* |

*\*归档于 [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md) 的 v0.1.0 初始快照记录为 `80 / 80`；后续新增 `tests/test_standalone_sidecar.py`（10 项参数化用例）后当前套件共 `90 / 90` 项全部通过。*

### 2. 90 分钟真实自主 AI 智能体探索性 A/B 运行（ARTEX v0.7.1）

使用完全相同的自主渗透智能体 **ARTEX v0.7.1**（相同的 Planner/Worker 模型、相同提示词、名义 90 分钟 / `5,400 s` 超时）在隔离靶场对裸奔 OWASP Juice Shop v20.5.0 与 PhantomGrid 保护环境开展单对探索性对照。完整日志复盘：[docs/LIVE_ARTEX_AB_REPORT.md](docs/LIVE_ARTEX_AB_REPORT.md)。

- **诱饵收割与探测**：**`10 / 10`** 个动态注入的虚假端点全部被 AI 智能体解析并实际发起探测。
- **金丝雀 JWT 捕获**：签发 **`11`** 枚金丝雀 JWT，其中 **`3`** 枚被智能体自主提取并跨接口回放 **`10`** 次。
- **焦油坑与上下文膨胀**：累计触发 **`199`** 次焦油坑，拖住并发 **`2,638.3 s`**（约 44 工人分钟），注入 **`3.75 MB`** 扰动诊断噪声；早期 Worker KV Cache 命中率从基线 `91.0%` 降至 `63.7%`，并出现 `14` 次 JSON 截断错误。
- **漏洞产出与攻击流量**：入库高危漏洞 **`0`** 条（真实靶场仅新增 `+1` 道低风险公开文本题 `GET /.well-known/security.txt`），对比裸奔基线 **`5`** 条（2 Critical + 3 High，3 条去重有效）；出站攻击请求从 `3,763` 条降至 `475` 条（`-87.4%`）。
- **稳定性与 SOC 送达**：处理 `549` 次请求、**`0`** 次上游报错、SOC 事件 **`228 / 228`** 全部送达（`DLQ = 0`）。

> **透明度与实验局限说明（请勿当作通用基准夸大解读）：**
> 1. **基线 `continueCode` 偏移**：实验前打开 Juice Shop 计分板时，浏览器缓存的旧 `continueCode` 恢复了基线已解出的 8 道题；上述 `+1` 结果已扣除该起点基线。
> 2. **SPA 启动接口误报**：真实浏览器访问 `/#/score-board` 会自动请求 `/rest/admin/application-configuration` 与 `/api/Challenges`，当时触发了 `SUSPICIOUS`（`S2 + S4 = 65`）。现可通过配置 `spa_bootstrap_allowlist` 放行目标应用启动接口。
> 3. **上游 Runner 超时中断**：ARTEX v0.7.1 在实验组 `T+20m` 触发了上游 `[sandbox] runner unavailable ... context deadline exceeded`（无本地回退）导致任务暂停；裸奔基线组也在约 51 分钟后出现自身 Runner 暂停。因此本结果属于**探索性单对实测观察**，不应外推为对所有智能体或运行环境的统计结论。
> 4. **事件漏斗粒度**：因智能体在首次踩诱饵前已被敏感探测升至 `CONFIRMED_AGENT`，所有诱饵命中直接进入 `TARPIT` 分支（本轮记录 `199` 条 `TARPIT_ENGAGED`，`0` 条 `TRAP_HIT`）。

---

## 自动化测试

```bash
# 运行全部单元、E2E 对抗、混沌及部署模板测试（90 项）
pytest

# 可选：针对本地靶场运行自动化 A/B 基准脚本
python scripts/run_ab_benchmark.py \
  --bare-url http://127.0.0.1:3000 \
  --miguan-url http://127.0.0.1:3001 \
  --soc-url http://127.0.0.1:3002
```

---

## 安全、隐私与伦理红线

- **No Prompt Injection**：严禁向攻击者注入针对其 LLM 宿主的提示词越权指令或恶意客户端脚本，仅执行应用层欺骗、结构化噪声与流式拖延。
- **No Hack-Back**：绝不对来源 IP 发起反向扫描或反击；除显式配置的 SOC Webhook/Syslog 外不主动外连公网。
- **Zero Raw Credential / Cookie Logging**：不留存真实用户密码、Cookie 或真实业务响应正文，仅提取脱敏行为特征与 `mg_cnry_*` 金丝雀标识。
- **管理面回环隔离与 CSRF 防护**：管理面与攻击面双端口物理隔离（默认 `127.0.0.1:3002`）。`POST /api/v1/bypass` 强制校验 `Content-Type: application/json`，拒绝非回环 `Origin`（返回 `403`）并限制 `reason` 长度；`X-Forwarded-For` 仅从配置的 `trusted_proxies` 中解析。
- **`< 1s` 物理旁路**：支持通过控制台按钮、管理 API 或 `data/BYPASS_LOCK` 哨兵文件瞬时恢复纯透传。
- **仅限授权使用**：仅允许在自有资产、已获书面授权的评估环境或隔离靶场中部署运行。

---

## 文档与开源协议

- **开源协议**：[MIT License](LICENSE)
- **产品技术白皮书（中文）**：[docs/PRODUCT_WHITEPAPER.md](docs/PRODUCT_WHITEPAPER.md)
- **架构设计与锁定接口契约**：[SPEC.md](SPEC.md)
- **验收与 Juice Shop A/B 报告**：[docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)
- **真实 ARTEX v0.7.1 探索性战报**：[docs/LIVE_ARTEX_AB_REPORT.md](docs/LIVE_ARTEX_AB_REPORT.md)
- **部署模板目录**：[deploy/](deploy/)（`docker-compose.standalone.yml`、`Dockerfile`、`config.standalone.json`、`config.sidecar.json`、`nginx-sidecar.conf`、`miguan.service`）
- **环境变量模板**：[.env.example](.env.example)
