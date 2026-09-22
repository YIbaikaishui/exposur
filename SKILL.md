---
name: exposur
description: exposur — 面向 Agent 的 Web 供给面发现引擎。当用户要求"信息收集"、"扫暴露面"、"发现隐藏接口"、"找后台/泄露"、"盘点 Web 资产"、或为授权渗透测试侦察目标站点时使用。输出带 severity/confidence/next_steps 的结构化发现，可直接驱动后续决策。需要已安装 exposur 可执行文件。
---

# exposur Skill

对**已授权目标**执行 Web 供给面发现：入口画像、泄露模式、API 规范、密钥、JS 接口，一次调用返回完整暴露画像。

## 法律前提

仅在用户拥有合法授权的目标上使用。授权状态不明时先与用户确认。

## 快速开始

```bash
# 主命令：完整供给面发现（约 1~2 分钟/域名）
exposur discover -u http://target -o - 2>/dev/null

# 批量目标
cat targets.txt | exposur discover -o - 2>/dev/null

# 高价值快速模式：指定怀疑路径 + 关 JS
exposur discover -u http://target -p /.git/HEAD,/.env,/swagger.json --js-analysis=false

# 走代理（Burp）
exposur discover -u https://target --proxy http://127.0.0.1:8080
```

## 关键参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-u, --url` | — | 目标 URL；也支持 `-C targets.txt` 或 stdin 批量 |
| `-o -` | results/ | `-` 表示发现以 JSON Lines 写 stdout（其他输出走 stderr） |
| `-p, --path` | 空 | 追加自定义探测路径，逗号分隔 |
| `-t, --threads` | 20 | 并发探测数 |
| `--timeout` | 8s | 单请求超时 |
| `--js-analysis` | true | JS 深挖：接口提取 + 密钥扫描 + sourcemap |
| `--proxy` | 空 | `http://` 或 `socks5://` |
| `-v, --verbose` | false | 输出完整 next_steps 与 evidence |

## 输出契约

每条发现一个 JSON 对象（stdout 一行一条），按 severity 降序：

```json
{
  "category": "vcs_leak",
  "severity": "critical",
  "url": "http://target/.git/HEAD",
  "title": "Git 仓库泄露 (.git/HEAD)",
  "confidence": 0.9,
  "source": "pattern",
  "evidence": {"status_code": 200, "matched": "/.git/HEAD"},
  "next_steps": [{"action": "exploit-candidate", "target": "http://target/.git/HEAD",
                  "description": "尝试 git-dumper 恢复源码与密钥"}]
}
```

### category → Agent 动作对照

| category | 含义 | 建议动作 |
| --- | --- | --- |
| `vcs_leak` | .git/.svn 泄露 | git-dumper 恢复源码 |
| `env_config` | .env/配置泄露 | 提取 DB/AK/SK/内部地址 |
| `api_spec` | swagger/openapi/graphql | 解析全量 endpoint，测未授权 |
| `secret_key` | 硬编码密钥 | 只读验证有效性，按授权流程上报 |
| `js_endpoint` | JS 提取接口 | 逐个探测鉴权与注入面 |
| `source_map` | .js.map 暴露 | 还原源码 |
| `debug_exposure` | 调试端点/控制台 | 遍历子路径（env/heapdump 等） |
| `backup` | 备份可下载 | 下载比对提取差异 |
| `entry_profile` | 入口画像 | 登录页爆破面、TLS 异常 |
| `directory` | 目录/管理入口 | 递归深入 |

## Agent 工作流建议

1. **发现 → 分类**：按 severity 排序处理；critical/high 优先
2. **读 next_steps**：每条发现自带机器可执行的后续动作描述
3. **深入探测**：对 `api_spec` 解析出的 paths 逐个测试鉴权；对 `vcs_leak` 走恢复流程
4. **报告**：exposur 只做发现，不做利用；利用交给用户授权的其他工具

## 与目录扫描器的关系

exposur **不追求词表规模**。discover 默认只探测约 130 条高价值模式（泄露/规范/调试台）。
如需传统目录暴力扫描（递归/校准/JS 提取），使用 `exposur scan -u http://target -x php,bak --depth 2`，
它是 discover 管线内部的底层能力，不建议作为主入口。

## 注意事项

- SPA/通配 200 站点会自动校准过滤（结果中的 calibration 字段可见结论）
- 密钥输出已脱敏（前 6 位），完整值需回源取证
- 结果文件默认写 `results/surface_<host>.json`
