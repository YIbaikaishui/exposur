// Package surface 定义供给面发现领域的核心模型：
// Finding（发现）、Pattern（高价值模式）、Category/Severity 等值对象，
// 以及面向 Agent 的输出契约（Evidence 与 NextSteps）。
package surface

// Category 发现类别 —— Agent 依据它决定后续动作
type Category string

const (
	CatEntryProfile  Category = "entry_profile"  // 入口画像：协议/标题/登录页/指纹
	CatSecretKey     Category = "secret_key"     // 硬编码密钥/令牌
	CatVCSLeak       Category = "vcs_leak"       // .git/.svn/.hg 泄露
	CatEnvConfig     Category = "env_config"     // .env/配置文件泄露
	CatAPISpec       Category = "api_spec"       // swagger/openapi/graphql 暴露
	CatBackup        Category = "backup"         // 备份文件可下载
	CatDebugExposure Category = "debug_exposure" // actuator/druid/trace 等调试端点
	CatDirectory     Category = "directory"      // 目录/文件（信息类，无下一步动作时使用）
	CatJSEndpoint    Category = "js_endpoint"    // 从 JS 提取的接口
	CatCloudAsset    Category = "cloud_asset"    // 云存储桶/OSS 暴露
	CatSourceMap     Category = "source_map"     // .js.map 源码暴露
)

// Severity 风险等级
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	default:
		return 1
	}
}

// Finding 一条供给面发现。字段设计面向 Agent 消费：
//   - Category 决定 Agent 走哪条处理分支
//   - Evidence 给机器读（可结构化）
//   - NextSteps 给 Agent 直接执行的后续动作建议
type Finding struct {
	Category   Category   `json:"category"`
	Severity   Severity   `json:"severity"`
	URL        string     `json:"url"`
	Title      string     `json:"title,omitempty"`
	Confidence float64    `json:"confidence"` // 0.0 ~ 1.0
	Source     string     `json:"source"`     // 发现来源：pattern/js/spec/probe
	Evidence   Evidence   `json:"evidence"`
	NextSteps  []NextStep `json:"next_steps,omitempty"`

	StatusCode    int               `json:"status_code,omitempty"`
	ContentLength int64             `json:"content_length,omitempty"`
	TechStack     []string          `json:"tech_stack,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
}

// Evidence 证据：既保留关键标量便于 Agent 判断，也留 details 装任意结构
type Evidence struct {
	StatusCode    int                    `json:"status_code,omitempty"`
	ContentLength int64                  `json:"content_length,omitempty"`
	Matched       string                 `json:"matched,omitempty"` // 命中的模式/正则片段
	Details       map[string]interface{} `json:"details,omitempty"`
}

// NextStep Agent 可直接执行的后续动作
type NextStep struct {
	Action      string `json:"action"`         // 动作类型：fetch / parse / probe / exploit-candidate
	Target      string `json:"target"`         // 目标（URL 或命令描述）
	Description string `json:"description"`    // 人类可读说明
	Risk        string `json:"risk,omitempty"` // 授权前提下预估风险
}

// Pattern 一条高价值探测模式。
// 不拼词表总量，只保留高命中/高价值的模式（默认 ~200 条）。
type Pattern struct {
	Path     string   `json:"path"` // 相对路径，如 /.git/HEAD
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"` // 命中后的发现标题
	// Validate 命中判据：响应体包含任一关键字（大小写不敏感）
	BodyContainsAny []string `json:"body_contains_any,omitempty"`
	// ValidateStatus 期望状态码（默认 200）
	StatusCodes []int `json:"status_codes,omitempty"`
	// MinContentLength / MaxContentLength 内容长度区间（0 表示不限）
	MinContentLength int64 `json:"min_content_length,omitempty"`
	MaxContentLength int64 `json:"max_content_length,omitempty"`
	// ContentTypeAny 响应 Content-Type 需包含任一关键字（大小写不敏感）
	ContentTypeAny []string `json:"content_type_any,omitempty"`
	// DeepDive 命中后是否做二次深挖（如解析 swagger paths）
	DeepDive bool `json:"deep_dive,omitempty"`
}

// ShouldReport 判断一次探测响应是否算命中该模式
func (p *Pattern) ShouldReport(statusCode int, contentLength int64, bodyLower, contentType string) bool {
	codes := p.StatusCodes
	if len(codes) == 0 {
		codes = []int{200}
	}
	ok := false
	for _, c := range codes {
		if c == statusCode {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	if p.MinContentLength > 0 && contentLength < p.MinContentLength {
		return false
	}
	if p.MaxContentLength > 0 && contentLength > p.MaxContentLength {
		return false
	}
	if len(p.ContentTypeAny) > 0 {
		ctOK := false
		for _, want := range p.ContentTypeAny {
			if containsFold(contentType, want) {
				ctOK = true
				break
			}
		}
		if !ctOK {
			return false
		}
	}
	if len(p.BodyContainsAny) > 0 {
		for _, kw := range p.BodyContainsAny {
			if containsFold(bodyLower, kw) {
				return true
			}
		}
		return false
	}
	return true
}

// NextStepsFor 根据模式命中情况生成后续动作建议
func (p *Pattern) NextStepsFor(absURL string) []NextStep {
	switch p.Category {
	case CatVCSLeak:
		return []NextStep{{
			Action:      "exploit-candidate",
			Target:      absURL,
			Description: "尝试 git-dumper / 直接索引 .git 对象恢复源码与密钥",
		}}
	case CatAPISpec:
		return []NextStep{{
			Action:      "parse",
			Target:      absURL,
			Description: "解析规范文件，提取全部 endpoint 生成候选并逐个探测鉴权状态",
		}}
	case CatEnvConfig:
		return []NextStep{{
			Action:      "fetch",
			Target:      absURL,
			Description: "读取环境变量/配置，提取数据库连接、AK/SK、内部地址",
		}}
	case CatBackup:
		return []NextStep{{
			Action:      "fetch",
			Target:      absURL,
			Description: "下载备份文件，与线上文件比对提取差异（源码/旧接口/密钥）",
		}}
	case CatDebugExposure:
		return []NextStep{{
			Action:      "probe",
			Target:      absURL,
			Description: "遍历调试端点子路径（env/heapdump/nacos 等）",
		}}
	case CatCloudAsset:
		return []NextStep{{
			Action:      "probe",
			Target:      absURL,
			Description: "尝试 bucket 文件列举（?prefix=&max-keys）",
		}}
	case CatSourceMap:
		return []NextStep{{
			Action:      "fetch",
			Target:      absURL,
			Description: "下载 sourcemap 还原源码，提取接口与硬编码密钥",
		}}
	case CatSecretKey:
		return []NextStep{{
			Action:      "exploit-candidate",
			Target:      absURL,
			Description: "验证密钥有效性（只读操作），确认后按授权流程上报",
		}}
	}
	return nil
}

func containsFold(s, substr string) bool {
	return len(substr) == 0 || indexFold(s, substr) >= 0
}

func indexFold(s, substr string) int {
	n, m := len(s), len(substr)
	if m == 0 || m > n {
		return -1
	}
	first := lowerASCII(substr[0])
	for i := 0; i+m <= n; i++ {
		if lowerASCII(s[i]) != first {
			continue
		}
		match := true
		for j := 1; j < m; j++ {
			if lowerASCII(s[i+j]) != lowerASCII(substr[j]) {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}
