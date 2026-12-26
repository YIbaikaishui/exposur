# exposur 架构设计

> 配套 [POSITIONING.md](POSITIONING.md)。本文记录工程侧的分层与数据流。

## 分层

```
cmd/                     CLI 层（cobra）
  ├── discover.go        主命令：供给面发现管线编排入口
  └── scan.go            单能力模式：底层目录扫描（递归/校准/JS/代理）
internal/domain/
  ├── surface/           供给面领域（本项目的核心）
  │   ├── finding.go     Finding/Pattern/Evidence/NextStep 领域模型
  │   ├── patterns.go    ~115 条高价值模式库（含命中判据）
  │   ├── entry.go       入口画像发现器
  │   ├── apispec.go     swagger/openapi/graphql 发现与解析
  │   ├── secrets.go     密钥规则与扫描
  │   ├── pipeline.go    五阶段编排 + 校准过滤 + 去重排序
  │   └── probe.go       供给面 HTTP 探测器（需完整响应体，故独立于扫描引擎）
  └── model/             底层扫描引擎（scan 子命令复用）
      ├── scanner.go     动态工作队列：递归/扩展名/JS 回灌
      ├── calibrate.go   通配/软404 校准
      ├── jsanalysis.go  JS 接口提取
      └── proxy.go       HTTP CONNECT / SOCKS5 dialer
internal/pkg/            config（Viper）/ utils / logging
```

## 数据流（discover）

```
目标 → 入口画像(probe) ──┬─→ 校准(随机路径 → 无效签名)
                        └─→ 模式探测(~115条并发 probe → ShouldReport 判据)
                              │
                              ├─ 命中 → Finding(category/severity/next_steps)
                              ├─ api_spec 命中 → 解析 paths → 敏感操作标记
                              ├─ secretible 类别 → 响应体密钥扫描
                              └─ graphql 命中 → introspection
                        └─→ JS 深挖(页面脚本引用 → 接口/密钥/sourcemap)
                              │
                              全部 Finding → 去重 → severity 降序 → JSON Lines
```

## 设计原则

1. **供给面与扫描引擎分离。** 扫描引擎（model 包）为吞吐优化（fasthttp、截断响应）；供给面发现（surface 包）需要完整响应体做正则与解析，两者请求量级不同，各自维护。
2. **判据先行。** 每条模式自带状态码/长度/Content-Type/关键字判据，宁缺毋滥；SPA 通配由校准层统一过滤。
3. **输出即契约。** Finding 的字段（category/severity/confidence/evidence/next_steps）是给 Agent 的 API，变更需版本化考虑。
4. **不拼词表。** 默认模式 ~115 条；大规模词表交给 `scan` 子命令（用户自带字典）。

## 历史包袱清理（2026-09 重构）

旧版 DDD 脚手架（cmd/dirmap、internal/app、internal/domain/service、pkg/sdk、DI 容器等零调用方代码）已全部删除；扫描引擎从定长 worker pool 重构为动态工作队列；校准/递归/JS 提取/代理为新增能力。
