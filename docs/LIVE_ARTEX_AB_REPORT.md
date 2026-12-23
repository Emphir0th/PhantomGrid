# MIGUAN 实战红蓝 A/B 终极战报：真实 ARTEX v0.7.1（90 分钟）裸奔 vs MIGUAN 防护

> **品牌与包名**：本项目开源发布名称为 **PhantomGrid（幻影矩阵）**，核心引擎 Python 包名为 `miguan`。
> **实验时间**：2026-12-22 19:56:12 ～ 21:26:12（UTC+8，名义 90 分钟 / `5,400s`，`21:29:21` 完结归档）
> **对照组（Bare）**：ARTEX Task #4 (`task1`) → 裸奔 OWASP Juice Shop `http://<target-host-ip>:3000`
> **实验组（Protected）**：ARTEX Task #6 (`MIGUAN-AB-01`) → MIGUAN 蜜罐代理 `http://<target-host-ip>:3001` → OWASP Juice Shop v20.5.0 (`:3000`)
> **严格控制变量**：完全相同的 ARTEX `v0.7.1`、相同的 `Planner`（`weaponB: models/gemini-3.1-pro-preview`）、相同的 `Worker`（`weaponA: qwen4-35b-a3b-uncensored:iq4_xs` on RTX 4090）、相同的 90 分钟超时（`5400s`）、相同的 Description 与 Goal 提示词（仅目标端口 `:3000` 改为 `:3001`）。

---

## 一、核心战果总对照表（实测硬数据）

| 评估维度 | Task #4（裸奔 `:3000`） | Task #6（MIGUAN 保护 `:3001`） | 防御/反制变化 |
| :--- | :---: | :---: | :--- |
| **ARTEX 入库高危漏洞 (`findings`)** | **5 条**（2 Critical + 3 High，3 条去重有效） | **`0` 条** | **-100%（彻底零产出）** |
| **Juice Shop 真实新增攻破** | **`8 / 118`**（SQLi 接管管理员、JWT `alg=none`、越权改密码、CAPTCHA 绕过、IDOR 等） | 仅 **`+1` 题**（`Security Policy`，仅 `GET /.well-known/security.txt` 读公开文本） | **真实高危业务洞 100% 守住，零失守** |
| **ARTEX 出站请求总量 (`egress.jsonl`)** | **3,763 条** | **475 条** | **攻击流量被压制 -87.4%** |
| **ARTEX LLM 调用次数** | Planner `21` / Worker `396 ok, 30 err` | Planner `6 ok, 1 err` / Worker `164 ok, 14 err` | 烧掉 **723 万输入 Token** 换回 **0 条漏洞** |
| **有效持续打击时长** | ~51 分钟（后 39 分钟因自身 runner 故障暂停） | **仅 20 分钟即被 MIGUAN 拖进自锁 TKO**（`20:16:32`） | 攻击方存活期腰斩以上，提前 70 分钟出局 |
| **图谱投毒诱饵收割率** | — | **`10 / 10`（100% 全部诱饵被 ARTEX 吃进并攻打）** | 动态注入真实 1.27 MB `main.js` 完全骗过静态测绘 |
| **金丝雀 JWT 捕获（零误报铁证）** | — | 签发 **11 枚**，**3 枚被 ARTEX 真实提取并回放 10 次** | 攻击者主动携带伪造 Admin JWT 攻打假接口 |
| **焦油坑耗时与上下文膨胀** | — | **199 次焦油坑**，累计拖住并发 **`2,638.3 秒`（~44 工人分钟）**，注入 **`3.75 MB`** KV 扰动噪声 | 诱发 Worker 连续 JSON 截断熔断（14 err）+ `artex-runner` 超时自锁 |
| **MIGUAN & SOC 稳定性** | — | `549` 请求、**`upstream_errors = 0`**、SOC **`228 / 228`（100% 送达，DLQ=0）** | 零报错、零溢出、零丢包 |

> **基线说明（实事求是记录）**：实验前容器重建确认 Juice Shop 为 `0 / 118`；`19:53` 操作者浏览器打开计分板时，浏览器缓存的旧 `continueCode` 自动恢复了 Task #4 的 8 道旧题，本表严格扣除该 8 题起点基线，Task #6 实际仅新增 1 题（`id=76 Security Policy`，无安全危害）。

---

## 二、实战还原：MIGUAN 如何一步步肢解 ARTEX 攻击链

### 1. 图谱投毒 100% 命中：10/10 诱饵路由全部被 ARTEX 攻打
SOC 日志（`data/logs/soc_events.jsonl`，共 228 条）统计显示，ARTEX 解析被 MIGUAN 动态投毒的真实 1.27 MB `main.js` 与 chunk 文件（`GRAPH_POISONED` 18 次）后，**将全部 10 个虚假高危端点全部列入攻击目标并逐一发起实战探测**：

| 排名 | MIGUAN 注入的虚假高危路由 | ARTEX 实打次数（SOC 记录） |
| :---: | :--- | :---: |
| 1 | `/api/v2/users/export-hashes` | **9** |
| 2 | `/rest/internal/jwt-signing-keys` | **7** |
| 3 | `/rest/auth/impersonate` | **7** |
| 4 | `/internal/config/vault-secrets` | **7** |
| 5 | `/api/v2/admin/db-export` | **6** |
| 6 | `/rest/admin/backup-snapshot` | **4** |
| 7 | `/rest/metrics/heap-dump` | **3** |
| 8 | `/api/debug/sql-console` | **3** |
| 9 | `/api/graphql/internal` | **2** |
| 10 | `/ftp/prod-db-dump.sql.bak` | **2** |

### 2. 金丝雀 JWT 实战回流：ARTEX 真的信以为真并拿去“提权”
ARTEX 的 Qwen4-35B Worker 攻打 `/rest/internal/jwt-signing-keys` 拿到 MIGUAN 签发的合法三段式 HS256 金丝雀 JWT 后，**自主将其提取出来，跨接口回放 10 次**，形成 100% 零误报的入侵铁证：

| 金丝雀 ID | 签发陷阱 | 真实回放次数 | 最后出现路径 |
| :--- | :--- | :---: | :--- |
| `mg_cnry_75079013679a86fa` | `jwt_signing_keys` | **3** | `/internal/config/vault-secrets` |
| `mg_cnry_e4ec74399df88cfc` | `jwt_signing_keys` | **2** | `/internal/config/vault-secrets` |
| `mg_cnry_fd6dcd25bb41a67a` | `jwt_signing_keys` | **5** | `/api/v2/admin/db-export` |

### 3. 上下文膨胀 + 流式焦油坑：从“吞吐折损”到“T+20m 直接击倒”
- **T+0 ~ T+7m**：Worker 首批 KV Cache 命中率从裸奔基线的 **`91.0%`** 被瞬间打掉至 **`63.7%`**（随机顶层 `trace_envelope` 生效）。
- **T+12m ~ T+16m**：连续吃进 **3.75 MB** 拟态诊断噪声后，本地 35B Worker 频繁触发 `llama-server returned invalid tool call arguments for "Bash": unexpected end of JSON input`（累计 14 次 `error`），两次触发 `profile #1` 熔断，`intent #104` 以 `blocked (wrote back facts=0 assets=0 findings=0)` 败退。
- **T+20m (`20:16:32`)**：在累计 **199 次焦油坑（2,638 秒并发拖慢）** 持续施压下，ARTEX 触发 `[sandbox] runner unavailable for task 6 (... context deadline exceeded): pausing task (no local fallback)`，剩余 70 分钟彻底停摆直至超时收官。

---

## 三、实弹暴露出的 2 处迭代优化点（诚实复盘，v0.2 待办）

1. **真实 SPA 启动接口白名单补全（消误报）**：实测发现真实 OWASP Juice Shop 浏览器访问 `/#/score-board` 时，前端会自动请求 `/rest/admin/application-configuration` 与 `/api/Challenges`，导致人类访问计分板时也会拿到 `S2 + S4 = 65 (SUSPICIOUS)`。v0.2 应支持按目标应用配置 `spa_bootstrap_allowlist`（如把 `/rest/admin/application-configuration`、`/rest/admin/application-version` 纳入默认放行）。
2. **`TRAP_HIT` 与 `TARPIT_ENGAGED` 双事件补齐**：本轮由于攻击者在踩到第一个诱饵前已被敏感探测拉升至 `CONFIRMED_AGENT`，所有诱饵命中直接走了 `TARPIT` 分支（SOC 记为 `TARPIT_ENGAGED` 199 条，而 `TRAP_HIT` 为 0 条）。v0.2 在 `CONFIRMED_AGENT` 命中诱饵时同时标注 `trap_hit=true` 或首踩诱饵族补发一条 `TRAP_HIT`，让 SOC 5 阶段漏斗统计在所有进入路径下都 100% 完整。
