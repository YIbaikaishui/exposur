<p align="center">
  <img src="assets/readme/hero.svg" width="100%" alt="exposur：面向 AI Agent 的 Web 供给面发现引擎——一条命令返回带 severity 与 next_steps 的结构化发现">
</p>

<p align="center"><sub>图示为 2026-12-26 对本地授权靶场的实测输出，目标地址以 <code>&lt;target&gt;</code> 占位。</sub></p>

<p align="center">
  <img src="assets/logo.svg" width="52" height="52" alt="exposur logo"><br>
  <strong>一次调用，拿回目标的完整暴露画像。</strong><br>
  入口画像、泄露、API 规范、密钥、JS 接口——每条发现自带 severity 与 next_steps，Agent 拿到就能决策下一步。
</p>

<p align="center">
  <img alt="release v2.0.0" src="https://img.shields.io/badge/release-v2.0.0-B98CFF?style=flat-square&labelColor=0B0C10">
  <img alt="license MIT" src="https://img.shields.io/badge/license-MIT-2B313B?style=flat-square&labelColor=0B0C10">
  <img alt="go 1.23+" src="https://img.shields.io/badge/go-1.23%2B-2B313B?style=flat-square&labelColor=0B0C10">
  <img alt="patterns 115" src="https://img.shields.io/badge/patterns-115-2B313B?style=flat-square&labelColor=0B0C10">
  <img alt="tests 41" src="https://img.shields.io/badge/tests-41-2F6F52?style=flat-square&labelColor=0B0C10">
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> · <a href="#实测输出">实测输出</a> · <a href="#发现什么">发现什么</a> · <a href="#工作原理">工作原理</a> · <a href="#输出契约">输出契约</a> · <a href="#agent-接入">Agent 接入</a> · <a href="#边界与限制">边界与限制</a>
</p>

> [!WARNING]
> **仅限授权安全测试 / Authorized security testing only**
>
> exposur 只可用于你**拥有合法授权**的目标——自有资产的暴露面盘点，或已取得书面授权的渗透测试。
> 严禁对任何未经授权的第三方目标使用。发现仅用于你的授权流程：本项目不做漏洞利用，也不代你验证密钥有效性。
> 由此产生的任何法律后果由使用者自行承担。

## 快速开始

```bash
git clone https://github.com/YIbaikaishui/exposur.git
cd exposur
go build -o exposur .
```

第一条命令，对你有授权的目标跑一次完整发现：

```bash
./exposur discover -u https://example.com
```

结果默认写入 `results/surface_<host>.json`；终端同时打印按严重级排序的摘要。

给 Agent 或管道用，把发现以 JSON Lines 写到 stdout（横幅与日志自动走 stderr）：

```bash
./exposur discover -u https://example.com -o - 2>/dev/null | jq 'select(.severity=="critical")'
```

批量目标，`-C` 文件或 stdin 二选一：

```bash
./exposur discover -C targets.txt -o -
cat targets.txt | ./exposur discover -o -
```

只想验证几个怀疑路径、跳过 JS 深挖时：

```bash
./exposur discover -u https://example.com -p /.git/HEAD,/.env,/swagger.json --js-analysis=false
```

## 实测输出

以下是对本地授权靶场（`127.0.0.1`，一个刻意放了 `.git`、`.env`、Swagger 和硬编码密钥的测试站点）的真实输出，域名与内部地址不改动，仅作为字段结构示例：

```
[校准] 未发现通配行为
发现 11 条 (critical=3 high=2 medium=3 low=2 info=1)

[CRITICAL] 环境变量文件泄露 (.env) — <target>/.env
       matched: /.env
[CRITICAL] Git 仓库泄露 (.git/HEAD) — <target>/.git/HEAD
       matched: /.git/HEAD
[CRITICAL] AWS Access Key ID — <target>/static/app.js
       matched: AKIAFF****FF
       context: const AWS_KEY="AKIA****************";
[HIGH] Swagger 规范暴露 (swagger.json) — <target>/swagger.json
[HIGH] API 规范可解析（swagger2，2 个操作） — <target>/swagger.json
       paths(2): POST /admin/delete, GET /users
[MEDIUM] 管理后台入口 — <target>/admin/
[MEDIUM] JS 中提取到接口路径 — <target>/static/app.js
       endpoints: /api/v1/users, /api/v1/orders/list
[MEDIUM] API 规范中存在高风险敏感操作 — <target>/swagger.json
[LOW] Internal IP Disclosure — <target>/.env
[INFO] Acme Demo Portal — <target>
```

同一批发现的单行 JSON（`-o -` 输出的真实格式，已截断 headers）：

```json
{"category":"secret_key","severity":"critical","url":"<target>/static/app.js","title":"AWS Access Key ID","confidence":0.85,"source":"secret_scan","evidence":{"matched":"AKIAFF****FF","details":{"context":"const API=\"/api/v1/users\";const AWS_KEY=\"AKIA****************\";fetch(\"/api/v1/orders/list\");","line":1,"rule":"AWS Access Key ID","verify":true}},"next_steps":[{"action":"exploit-candidate","target":"<target>/static/app.js","description":"验证 AWS Access Key ID 的有效性（只读操作），确认后按授权流程上报"}]}
```

密钥值在输出前已脱敏（保留前 6 位），完整值需你按授权流程回源取证。

## 发现什么

| category | 内容 | 典型来源 |
| --- | --- | --- |
| `entry_profile` | 标题、Server 指纹、登录页、脚本引用、重定向链、TLS 证书 | 入口请求 |
| `vcs_leak` | `.git` / `.svn` / `.hg` / `.bzr` 泄露 | 模式库 |
| `env_config` | `.env`、Spring / Rails / Django 配置、云凭证文件 | 模式库 + 密钥扫描 |
| `api_spec` | Swagger / OpenAPI 全量操作、GraphQL introspection | 模式库 + 解析 |
| `secret_key` | AWS / 阿里云 / 腾讯云 AK、GitHub / GitLab Token、JWT、私钥块、数据库 URI | 响应体与 JS 扫描 |
| `js_endpoint` | 从打包 JS 中提取的接口路径 | JS 深挖 |
| `source_map` | 可还原源码的 `.js.map` | JS 深挖 |
| `debug_exposure` | Actuator、Druid、Nacos、Jolokia、H2、XXL-JOB 等 | 模式库 |
| `backup` | SQL dump、站点压缩包、编辑器备份文件 | 模式库 |
| `cloud_asset` | 云存储桶 / OSS 暴露 | 模式库 |
| `directory` | 管理入口、上传接口等目录级发现 | 模式库 / `-p` |

内置 115 条高价值模式与 18 条密钥规则，都带命中判据（状态码 / 长度 / Content-Type / 关键字），宁可漏报不误报。

## 为什么不是又一个目录扫描器

dirsearch / ffuf / feroxbuster 的游戏规则是**词表与速度**，那是社区多年积累的护城河，后来者没有胜算。

exposur 换赛道：**不拼词表总量，拼供给面覆盖度与输出契约。**

| 维度 | 目录扫描器 | exposur |
| --- | --- | --- |
| 枚举对象 | 路径 | 供给面：内容、接口、泄露、密钥、关联 |
| 输出 | 路径 + 状态码 | 带 severity / confidence / next_steps 的 Finding |
| 消费者 | 人 | Agent（人也能读） |
| 核心资产 | 词表规模 | 发现维度 × 输出契约 |
| 内容驱动 | 基本没有 | JS 接口提取、sourcemap 溯源、规范解析回灌 |

传统字典扫描看不到的东西——打包在 JS 里的接口、swagger 里的全量操作、`.env` 里的 AK/SK——才是这套工具的目标。

## 工作原理

<p align="center">
  <img src="assets/readme/workflow.svg" width="100%" alt="discover 的五段管线：入口画像、校准、115 条模式探测、内容深挖、输出契约">
</p>

1. **入口画像**：抓首页，取标题、Server 指纹、登录页特征、脚本引用、重定向链与 TLS 证书。
2. **校准**：随机路径探测，识别 SPA 通配 200 与软 404 的响应签名，后续命中按签名过滤——这是结果不被垃圾 200 淹没的前提。
3. **模式探测**：115 条模式并发探测，每条按状态码 / 长度 / Content-Type / 关键字判定，未达标不上报。
4. **内容深挖**：对命中响应做 OpenAPI / Swagger 解析并标出写操作与敏感接口；GraphQL 端点跑 introspection；`env_config` / `backup` / `debug_exposure` 等类别扫描密钥；页面引用的 JS 提取接口、扫密钥、找 sourcemap。
5. **输出契约**：按 `(category, url, title)` 去重，按严重级降序排列，输出 Finding 列表。

关键实现分别在 `internal/domain/surface/` 下的 `pipeline.go`（五阶段编排）、`patterns.go`（模式库）、`apispec.go`（规范解析）、`secrets.go`（密钥规则），底层目录引擎在 `internal/domain/model/`。更多细节见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [docs/POSITIONING.md](docs/POSITIONING.md)。

## 输出契约

每条发现是一个自包含的 JSON 对象，字段就是给 Agent 的 API：

```json
{
  "category": "vcs_leak",
  "severity": "critical",
  "url": "https://target/.git/HEAD",
  "title": "Git 仓库泄露 (.git/HEAD)",
  "confidence": 0.9,
  "source": "pattern",
  "evidence": { "status_code": 200, "content_length": 21, "matched": "/.git/HEAD" },
  "next_steps": [
    { "action": "exploit-candidate", "target": "https://target/.git/HEAD",
      "description": "尝试 git-dumper / 直接索引 .git 对象恢复源码与密钥" }
  ],
  "status_code": 200,
  "content_length": 21
}
```

| 字段 | 说明 |
| --- | --- |
| `category` | 决定 Agent 走哪条处理分支，取值见上表 |
| `severity` | `critical` / `high` / `medium` / `low` / `info`，输出按此降序 |
| `confidence` | 0.0 ~ 1.0，判定置信度（模式命中 0.9，密钥规则 0.85，JS 提取 0.8） |
| `source` | 发现来源：`pattern` / `secret_scan` / `js_analysis` / `api_spec` / `graphql` / `sourcemap` / `entry` |
| `evidence` | 机器可读的证据：状态码、长度、命中的模式、`details` 中的结构化细节 |
| `next_steps` | 可执行的后续动作：`fetch` / `parse` / `probe` / `exploit-candidate` |

`next_steps` 是建议而非自动执行的动作，是否执行、以什么授权范围执行，由你和你的流程决定。

## 命令参考

### `discover`（主命令）

| 参数 | 说明 | 默认 |
| --- | --- | --- |
| `-u, --url` | 单个目标；与 `-C` / stdin 三选一 | — |
| `-C, --common` | 目标列表文件，每行一个 URL | — |
| `-o, --output` | 输出目录；`-` 表示 JSON Lines 写 stdout | `results` |
| `-p, --path` | 追加自定义探测路径，逗号分隔 | 空 |
| `-t, --threads` | 并发探测数 | `20` |
| `--timeout` | 单请求超时，如 `8s` | `8s` |
| `--js-analysis` | JS 深挖：接口 / 密钥 / sourcemap | `true` |
| `--proxy` | `http://` 或 `socks5://` 代理 | 空 |
| `-v, --verbose` | 输出完整 `next_steps` | `false` |

### `scan`（底层目录引擎）

`discover` 的底层能力单独暴露：字典驱动、递归、校准、JS 接口回灌。默认读取仓库 `./data/` 下的路径字典（`common` / `dicc` / `paths`，约 9.7k 条），因此**请在仓库根目录运行**，或显式指定 `-w`。

```bash
./exposur scan -u https://target -x php,bak,zip --depth 2 -t 50
```

常用参数：`-x/--extensions`、`--depth`、`-w/--wordlist`、`--calibrate`、`--js-analysis`、`--proxy`、`-r/--retries`、`--rate-limit`、`--delay`、`--status-codes`、`--exclude-status`、`--exclude-size`、`-t/--threads`、`--timeout`。

> 日常请用 `discover`。`scan` 是保底手段：当你知道目标有特定技术栈、想用自备字典做穷举时再用。

## Agent 接入

[`SKILL.md`](SKILL.md) 是给 Agent 的接入说明：何时触发、如何解析输出、`category` 与建议动作的对照表、以及授权前提。AI Agent / 编码助手读取该文件即可把 exposur 接进侦察流程——无需 MCP 或其他重型集成。

典型循环：

1. 跑 `discover -o -`，按 severity 从高到低处理。
2. 读每条发现的 `next_steps`，在授权范围内决定下一步。
3. 对 `api_spec` 解析出的 paths 逐个测鉴权状态；对 `vcs_leak` 走源码恢复流程。
4. exposur 只做发现。利用交给你在授权范围内选定的其他工具。

## 边界与限制

写清楚做不到什么，比列出能做什么更重要：

- **只做发现，不做利用。** 不提供利用链、不自动验证密钥有效性、不做登录后测试；检测的是未授权即可见的部分。
- **不追求词表规模。** 默认 115 条高价值模式，不做全量目录爆破；穷举请用 `scan` 自带字典。
- **不改动目标数据。** 模式探测全是 GET；唯一的 POST 是 GraphQL introspection 查询，用于读取 schema。
- **校准有代价。** 在极端通配站点上，校准可能连真实命中的签名一起过滤，导致漏报——这是为了避免满屏假 200 做的取舍。
- **密钥只输出脱敏值。** 需要完整值请按授权流程回源，工具不代存凭据。
- **配置文件与遗留参数。** 根命令上仍挂着 `--ai-*`、`--mode`、`--tech-detect`、`-H` 等旧参数，它们不影响 `discover` / `scan` 的行为，AI 分析模块也未接入主流程；`config.json` 当前不被读取，`configs/dirmap.yaml` 只提供日志级别与目录。扫描参数一律以命令行 flag 为准，各子命令 `--help` 的 Flags 是唯一可信清单。

## 开发

```bash
go build ./...                 # 编译全部包
go vet ./...                   # 静态检查
go test ./...                  # 单元测试（cmd / model / surface 三个包）
```

41 个测试覆盖校准、JS 接口提取、扫描递归、模式判据、Swagger / OpenAPI 解析、GraphQL introspection、密钥识别与脱敏、管线端到端（含 SPA 通配过滤）。新增模式或规则时请一并补测试。

## 许可证

本项目采用 [MIT](LICENSE) 许可证。

Issue 与 PR 走 [GitHub Issues](https://github.com/YIbaikaishui/exposur/issues)。提交代码前请确认变更不包含真实目标数据、密钥或未授权测试结果。
