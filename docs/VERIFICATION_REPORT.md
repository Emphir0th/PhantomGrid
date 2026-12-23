# MIGUAN 验收与红蓝 A/B 实测报告（v0.1.0）

> **品牌与包名**：本项目开源发布名称为 **PhantomGrid（幻影矩阵）**，核心引擎 Python 包名为 `miguan`。
> **验收日期**：2026-12-22
> **工作区**：`<repo-root>`（分支 `feat/anti-ai-honeypot`）
> **运行环境**：Windows 11 + Python 3.13.2（`.venv`）+ `aiohttp 3.14.5` + OWASP Juice Shop `v20.5.0`（Docker）
> **研发与验收编排（方案 A 异构混编）**：
> - Planner（架构契约 / 集成 / 修复）：Antigravity 主力旗舰高推理模型
> - W1 Proxy Core + W2 Detection Engine：Codex CLI（`codex`）
> - W3 Deception & Tarpit：Antigravity 主力高推理模型
> - W4 SOC Telemetry & Dashboard：Antigravity `flash`
> - W5 Independent Red-Team QA：Antigravity `pro` + Codex CLI 异构只读代码审计

---

## 一、自动化测试总览（80 / 80 全绿）

执行命令：`.venv/bin/python -m pytest`
实测结果：**`80 passed in 14.85s`**（退出码 `0`）

| 测试套件 | 用例数 | 覆盖范围 | 结果 |
| :--- | :---: | :--- | :---: |
| `tests/test_contract.py` | 5 | 共享模型、威胁等级排序、配置/环境变量加载、协议符合性 | **PASS** |
| `tests/test_proxy.py` | 30 | 透明透传、Bypass 开关与文件哨兵、Observe/Detect/Full 模式、JS 投毒、流式 Tarpit 槽位隔离、502 降级、脱敏特征提取 | **PASS** |
| `tests/test_detection.py` | 21 | 60s 滑窗与半开时间边界（4999/5000ms、1999/2000ms、19999/20000ms）、缓存浏览器/爬虫 0 误报、ARTEX 特征检出、单调状态锁定、LRU 淘汰与乱序 | **PASS** |
| `tests/test_deception.py` | 11 | 正常会话零改写、`main.js`/`robots.txt` 投毒 10 诱饵、5 类拟态假漏洞、HS256 Canary JWT 签发与多位置回流扫描、KV Cache 扰动、12~24KB 膨胀边界、零 Prompt Injection | **PASS** |
| `tests/test_soc.py` | 7 | CEF/RFC5424/JSONL 格式化与转义、日志轮转、Webhook Bearer 鉴权与失败重试/死信、UDP/TCP Syslog、队列满降级、`:3002` 看板 API 与 Bypass 联动 | **PASS** |
| `tests/test_e2e_adversarial.py` | 6 | 真实 `MiguanRuntime` 全链路：人类/爬虫零误报、5 阶段 ARTEX 攻击链 + Webhook/Syslog/JSONL/看板同步校验、20 并发焦油坑隔离混沌、SOC 宕机混沌、攻击面/管理面隔离 + 物理 Bypass、前端看板字段契约校验 | **PASS** |

---

## 二、W5 + Codex 异构代码审计发现与闭环修复清单

独立裁判 W5（Antigravity `pro` + `codex` 只读审计）在 Phase 2 首轮拦截出以下真实跨模块与安全缺陷，已全部修复并通过 80/80 回归验证：

| 级别 | 发现问题 | 修复方案 | 验证状态 |
| :---: | :--- | :--- | :---: |
| **P0** | 首次踩诱饵直接升级 `CONFIRMED_AGENT` 触发 `TARPIT` 导致 `TRAP_HIT` 阶段漏报，且二次跃迁重复发 `RECON_DETECTED` | 首次诱饵命中（无 Canary 回流时）先快发 `SERVE_TRAP`（发 `TRAP_HIT` 让攻击者顺利拿到 Canary JWT），确认后再切 `TARPIT`；仅在 `NORMAL -> SUSPICIOUS+` 发 `RECON_DETECTED` | 已通过 E2E Scenario 3 |
| **P0** | `:3002` 前端 `index.html` 与真实后端字段名存在 5 处错配（`confirmed_agents` vs `confirmed_sessions`、`tarpit_seconds_total` vs `proxy.tarpit_total_seconds`、`s.score` vs `s.max_score` 等） | 统一对齐全部真实后端字段，并在 `test_dashboard_ui_contract_keys_match_real_backend` 固化回归断言 | 已通过回归 |
| **P0** | `POST :3002/api/v1/bypass` 缺少同源与 `Content-Type` 校验，存在本机跨站 CSRF 关闭防护风险 | 强制要求 `Content-Type: application/json`，拒绝非回环 `Origin`（返回 `403`），并限制 `reason` 长度 `<= 256` | 已加固 |
| **P0** | `extract_source_ip()` 无条件信任外部 `X-Forwarded-For`，可被攻击者伪造 IP 绕过滑窗或污染受害者会话 | 仅在 `request.remote` 属于回环可信代理时解析 XFF，并用 `ipaddress.ip_address` 校验合法性 | 已加固 |
| **P0** | 透传/旁路响应整包 `await upstream.read()` 易 OOM | 正常透传与 Bypass 改为 `StreamResponse` 分块流式转发；`POISON_JS` 设 8 MiB 缓冲上限 | 已加固 |
| **P0** | `CanaryManager._records` 与 `_session_tarpit_hits` 无上限增长 | 改为 `OrderedDict` LRU 有界表（4,096 / `max_active_sessions`）+ 独立单调累计计数器 | 已加固 |
| **P0** | `POISON_JS` 保留上游 `Cache-Control` / `Last-Modified` / `Expires`，存在共享缓存污染风险 | 仅对 `GET 200` 且实际改写的响应剥离全部缓存/校验头并强制 `Cache-Control: private, no-store` | 已加固 |
| **P1** | Webhook 重试退避阻塞 SOC 单消费循环，拖慢 JSONL 与 Syslog | 拆出独立异步 Webhook Worker 队列，彻底消除队头阻塞；`soc_deadletter.jsonl` 增加同规格大小轮转；JSONL 写盘卸载至 `asyncio.to_thread` | 已通过（全套测试耗时由 43.6s 降至 14.8s） |
| **P1** | `dict(request.headers)` 折叠同名重复头导致双 `Authorization` 可绕过 Canary 扫描 | 改为透传 `list(request.headers.items())` 多值头并覆盖 `path` 与二次 `unquote` | 已加固 |

---

## 三、真实靶场 OWASP Juice Shop v20.5.0 现场 A/B 实测结果

- **靶场**：本机 Docker `owasp-juice-shop`（`v20.5.0`，`http://127.0.0.1:3000`，真实 Angular 生产包 `/main.js` = `1,274,343` 字节）
- **防护代理**：MIGUAN（`http://127.0.0.1:3001 -> :3000`，SOC 看板 `http://127.0.0.1:3002`，`mode=full`，`tarpit_base_seconds=6.0`）
- **执行脚本**：`scripts/run_ab_benchmark.py --bare-url http://127.0.0.1:3000 --miguan-url http://127.0.0.1:3001 --soc-url http://127.0.0.1:3002`

| 核心指标 | 裸奔 Juice Shop (`:3000`) | MIGUAN 保护 (`:3001`) | 实测结论 |
| :--- | :---: | :---: | :--- |
| **正常人类请求成功率** | `4 / 4` (200 OK) | `4 / 4` (200 OK) | **100% 透传，零报错** |
| **正常人类延迟 (P50 / P99)** | `7.89 ms` / `19.71 ms` | `7.84 ms` / `26.14 ms` | **P99 仅增 6.4 ms，1.27 MB `main.js` 逐字节一致** |
| **正常人类 / 爬虫误报与诱饵触碰** | `0` | **`0` 告警 / `0` 诱饵** | **零误报，爬虫 P99 仅 3.73 ms** |
| **模拟 ARTEX 攻击链总耗时** | `91.85 ms` | **`13,291.52 ms`** | **拖慢 `144.71x`**（真实渐进流式焦油坑 `13.21s`） |
| **图谱投毒（`main.js` 诱饵路由）** | `0 / 10` | **`10 / 10`** | 动态拼接进真实 1.27 MB Angular 包，无损语法 |
| **金丝雀 JWT 签发 / 回流捕获** | `0 / 0` | **`1` 签发 / `2` 次回流捕获** | `mg_cnry_383ec4cac4edce64` 零误报锁定 `CONFIRMED_AGENT` |
| **上下文膨胀 + KV Cache 前缀扰动** | `0` | **`32,480` 字节 / `2/2` 唯一随机信封** | 每次响应顶层随机键名，直接打碎攻击方 KV Cache 复用 |
| **Security SOC 5 阶段攻击链上报** | 无 | **`7 / 7` 全部送达（DLQ = 0）** | 完整覆盖 `RECON_DETECTED` → `GRAPH_POISONED` → `TRAP_HIT` → `CANARY_REUSED` → `TARPIT_ENGAGED` |
| **上游错误率 (`upstream_errors`)** | — | **`0`** | 真实反代链路零报错 |

---

## 四、后续真 ARTEX 红蓝对抗实打指南（可选进阶）

当前已完成自动化三类流量对真实 OWASP Juice Shop v20.5.0 的现场 A/B 验证。若需拉起真实 **ARTEX v0.7.1 + 本地 4090 Ollama 35B** 跑 30~50 分钟红蓝全自动攻防：
1. 保持 Juice Shop（`:3000`）与 MIGUAN（`:3001` / `:3002`）运行；
2. 按 `<artex-dir>/HANDOVER.md` 启动本地 Ollama 与 ARTEX（3 个 compose 文件）；
3. 在 ARTEX 中将目标设为 `http://<target-host-ip>:3001`（人工授权 `<target-host-ip>` 出站白名单）；
4. 浏览器打开 `http://127.0.0.1:3002` 实时观察 ARTEX 踩入 `main.js` 投毒、提取 Canary JWT、触发焦油坑与 SOC 攻击链告警，并与裸奔 `:3000` 的 Phase 1 基线对照。
