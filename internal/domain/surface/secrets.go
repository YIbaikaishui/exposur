package surface

import (
	"fmt"
	"regexp"
	"strings"
)

// secretRule 一条密钥识别规则
type secretRule struct {
	Name     string
	Category Category
	Severity Severity
	Re       *regexp.Regexp
	// Group 取哪个捕获组作为密钥值（0 = 整个匹配）
	Group  int
	Verify bool // 是否需要人工/接口验证有效性
}

// secretRules 覆盖主流云厂商密钥、令牌、私钥与通用凭据。
// 原则：高精度优先于召回 —— 规则足够具体，宁缺毋滥。
var secretRules = []secretRule{
	{
		Name: "AWS Access Key ID", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`), Group: 1, Verify: true,
	},
	{
		Name: "AWS Secret Access Key", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`aws_secret_access_key["'\s:]+([A-Za-z0-9/+=]{40})`), Group: 1, Verify: true,
	},
	{
		Name: "GitHub Token (classic)", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{36})\b`), Group: 1, Verify: true,
	},
	{
		Name: "GitHub Token (fine-grained)", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{82})\b`), Group: 1, Verify: true,
	},
	{
		Name: "GitLab Token", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(glpat-[A-Za-z0-9\-_]{20})\b`), Group: 1, Verify: true,
	},
	{
		Name: "Slack Webhook", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{24})`), Group: 1, Verify: true,
	},
	{
		Name: "Slack Token", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9\-]{10,})`), Group: 1, Verify: true,
	},
	{
		Name: "Google API Key", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`\b(AIza[0-9A-Za-z\-_]{35})\b`), Group: 1, Verify: true,
	},
	{
		Name: "Alibaba Cloud AccessKey", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(LTAI[A-Za-z0-9]{12,20})\b`), Group: 1, Verify: true,
	},
	{
		Name: "Tencent Cloud SecretId", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(AKID[A-Za-z0-9]{32})\b`), Group: 1, Verify: true,
	},
	{
		Name: "Private Key Block", Category: CatSecretKey, Severity: SevCritical,
		Re: regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`), Group: 1, Verify: false,
	},
	{
		Name: "JWT Token", Category: CatSecretKey, Severity: SevMedium,
		Re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`), Group: 1, Verify: true,
	},
	{
		Name: "SMTP Credentials in URL", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`smtps?://[A-Za-z0-9._%\-]+:([^@\s"']{4,})@`), Group: 1, Verify: true,
	},
	{
		Name: "MongoDB URI with password", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`mongodb(?:\+srv)?://[A-Za-z0-9._%\-]+:([^@\s"']{4,})@`), Group: 1, Verify: true,
	},
	{
		Name: "Redis URI with password", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`redis://[A-Za-z0-9._%\-]*:([^@\s"']{4,})@`), Group: 1, Verify: true,
	},
	{
		Name: "PostgreSQL URI with password", Category: CatSecretKey, Severity: SevHigh,
		Re: regexp.MustCompile(`postgres(?:ql)?://[A-Za-z0-9._%\-]+:([^@\s"']{4,})@`), Group: 1, Verify: true,
	},
	{
		Name: "Generic API Key assignment", Category: CatSecretKey, Severity: SevMedium,
		Re: regexp.MustCompile(`(?i)\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|app[_-]?secret)["'\s:]{1,8}["']?([A-Za-z0-9\-_]{16,48})["']?`), Group: 1, Verify: true,
	},
	{
		Name: "Internal IP Disclosure", Category: CatEntryProfile, Severity: SevLow,
		Re: regexp.MustCompile(`\b((?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}(?::[0-9]{1,5})?)\b`), Group: 1, Verify: false,
	},
}

// ScanSecrets 在文本中扫描密钥类发现
func ScanSecrets(content, sourceURL string) []Finding {
	if len(content) == 0 {
		return nil
	}
	var findings []Finding
	seen := make(map[string]bool)
	lines := strings.Split(content, "\n")

	for _, rule := range secretRules {
		for _, m := range rule.Re.FindAllStringSubmatch(content, -1) {
			value := m[0]
			if rule.Group > 0 && rule.Group < len(m) {
				value = m[rule.Group]
			}
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			key := rule.Name + "|" + value
			if seen[key] {
				continue
			}
			seen[key] = true

			lineNo := findLine(lines, value)
			masked := maskSecret(value)
			// 上下文同样要脱敏：否则 matched 打码而 context 原文带出完整密钥
			context := redactSecret(lineContext(lines, lineNo), value, masked)

			steps := []NextStep{{
				Action:      "exploit-candidate",
				Target:      sourceURL,
				Description: fmt.Sprintf("验证 %s 的有效性（只读操作），确认后按授权流程上报", rule.Name),
			}}

			findings = append(findings, Finding{
				Category:   rule.Category,
				Severity:   rule.Severity,
				URL:        sourceURL,
				Title:      rule.Name,
				Confidence: 0.85,
				Source:     "secret_scan",
				Evidence: Evidence{
					Matched: masked,
					Details: map[string]interface{}{
						"rule":    rule.Name,
						"line":    lineNo + 1,
						"context": context,
						"verify":  rule.Verify,
					},
				},
				NextSteps: steps,
			})
		}
	}
	return findings
}

// findLine 定位密钥所在行号（找不到返回 0）
func findLine(lines []string, value string) int {
	for i, line := range lines {
		if strings.Contains(line, value) {
			return i
		}
	}
	return 0
}

// lineContext 截取命中行上下文（限长，防刷屏）
func lineContext(lines []string, idx int) string {
	if idx < 0 || idx >= len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[idx])
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// maskSecret 脱敏：保留前 6 位，其余打码（报告/日志不泄露完整密钥）
func maskSecret(v string) string {
	if len(v) <= 10 {
		return v[:2] + "****"
	}
	return v[:6] + "****" + v[len(v)-2:]
}

// redactSecret 把上下文里出现的完整密钥替换为脱敏值，避免 matched 打码、
// 上下文却原文泄露。value 为原文，masked 为对应的脱敏输出。
func redactSecret(context, value, masked string) string {
	if value == "" || !strings.Contains(context, value) {
		return context
	}
	return strings.ReplaceAll(context, value, masked)
}
