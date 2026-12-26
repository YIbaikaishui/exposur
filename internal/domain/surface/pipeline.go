package surface

import (
	"strings"
	"sync"
	"time"

	"github.com/YIbaikaishui/exposur/internal/domain/model"
	"github.com/YIbaikaishui/exposur/internal/pkg/utils"
)

// Options 供给面发现配置
type Options struct {
	Target      string        // 目标 URL（必填）
	Concurrency int           // 并发（默认 20）
	Timeout     time.Duration // 单请求超时（默认 8s）
	Proxy       string        // 代理
	JSAnalysis  bool          // JS 分析（默认 true）
	MaxJSAssets int           // 最多深挖的 JS 文件数（默认 8）
	DirDepth    int           // 命中高价值模式后再做一轮同级目录派生（默认 0，不开启）
	ExtraPaths  []string      // 用户通过 -p 追加的模式路径
}

// Pipeline 供给面发现管线
type Pipeline struct {
	opts   Options
	prober *Prober
	mu     sync.Mutex
}

// NewPipeline 创建管线
func NewPipeline(opts Options) (*Pipeline, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 20
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.MaxJSAssets <= 0 {
		opts.MaxJSAssets = 8
	}
	prober, err := NewProber(opts.Timeout, opts.Proxy)
	if err != nil {
		return nil, err
	}
	return &Pipeline{opts: opts, prober: prober}, nil
}

// Result 一次供给面发现的结果
type Result struct {
	Target      string     `json:"target"`
	StartedAt   time.Time  `json:"started_at"`
	DurationMS  int64      `json:"duration_ms"`
	Findings    []Finding  `json:"findings"`
	Calibration *CalibInfo `json:"calibration,omitempty"`
}

// CalibInfo 校准结论概要
type CalibInfo struct {
	Wildcard          bool `json:"wildcard"`
	InvalidSignatures int  `json:"invalid_signatures"`
}

// Run 执行供给面发现全流程
func (p *Pipeline) Run() (*Result, error) {
	started := time.Now()
	result := &Result{Target: p.opts.Target, StartedAt: started}
	add := func(fs ...Finding) {
		result.Findings = append(result.Findings, fs...)
	}

	// ---- 阶段 1：入口画像 ----
	prof, entryF, err := p.prober.ProbeEntry(p.opts.Target)
	if err != nil {
		return nil, err
	}
	add(*entryF)

	baseURL := hostOf(prof.FinalURL)
	if prof.FinalURL == "" {
		baseURL = hostOf(p.opts.Target)
	}

	// ---- 阶段 2：校准（识别通配响应，避免误报）----
	var invalidSigs []model.InvalidSignature
	if cal, calErr := model.Calibrate(p.opts.Target, model.WithCalibrationTimeout(p.opts.Timeout)); calErr == nil {
		invalidSigs = cal.InvalidSignatures
		result.Calibration = &CalibInfo{Wildcard: cal.Wildcard, InvalidSignatures: len(cal.InvalidSignatures)}
	}

	// ---- 阶段 3：高价值模式探测 ----
	patterns := append([]Pattern{}, BuiltinPatterns...)
	for _, ep := range p.opts.ExtraPaths {
		if !strings.HasPrefix(ep, "/") {
			ep = "/" + ep
		}
		patterns = append(patterns, Pattern{
			Path: ep, Category: CatDirectory, Severity: SevLow,
			Title: "自定义路径命中", StatusCodes: []int{200, 301, 302, 401, 403},
		})
	}

	type patternHit struct {
		pattern Pattern
		resp    *Response
	}
	var (
		hitMu   sync.Mutex
		hits    []patternHit
		bodyIdx sync.Map // url -> *Response（供后续阶段复用已取回的响应）
	)

	sem := make(chan struct{}, p.opts.Concurrency)
	var wg sync.WaitGroup
	for _, pat := range patterns {
		wg.Add(1)
		go func(pat Pattern) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			target := baseURL + pat.Path
			resp, err := p.prober.Get(target)
			if err != nil {
				return
			}
			if isInvalidSignature(resp, invalidSigs) {
				return
			}
			if !pat.ShouldReport(resp.StatusCode, resp.ContentLength, strings.ToLower(string(resp.Body)), resp.ContentType) {
				return
			}
			hitMu.Lock()
			hits = append(hits, patternHit{pattern: pat, resp: resp})
			hitMu.Unlock()
			bodyIdx.Store(target, resp)
		}(pat)
	}
	wg.Wait()

	// 处理命中：生成 Finding；api spec 深挖
	for _, hit := range hits {
		pat := hit.pattern
		resp := hit.resp
		f := Finding{
			Category:      pat.Category,
			Severity:      pat.Severity,
			URL:           resp.URL,
			Title:         pat.Title,
			Confidence:    0.9,
			Source:        "pattern",
			StatusCode:    resp.StatusCode,
			ContentLength: resp.ContentLength,
			Evidence: Evidence{
				StatusCode:    resp.StatusCode,
				ContentLength: resp.ContentLength,
				Matched:       pat.Path,
			},
			NextSteps: pat.NextStepsFor(resp.URL),
			Headers:   flattenHeaders(resp.Headers),
		}
		add(f)

		// 响应体上的密钥扫描（.env / 配置 / 备份等高价值目标优先）
		if isSecretibleBody(pat.Category) && len(resp.Body) > 0 {
			add(ScanSecrets(string(resp.Body), resp.URL)...)
		}

		// API 规范深挖
		if pat.DeepDive && looksLikeAPISpec(resp) {
			if spec := ParseAPISpec(resp.Body); spec != nil {
				add(APISpecFindings(spec, resp.URL)...)
			}
		}
		// GraphQL introspection
		if pat.Path == "/graphql" || pat.Path == "/api/graphql" || pat.Path == "/v1/graphql" {
			if gf := p.probeGraphQL(resp.URL); gf != nil {
				add(*gf)
			}
		}
	}

	// ---- 阶段 4：JS 深挖（接口提取 + 密钥 + sourcemap）----
	if p.opts.JSAnalysis && prof != nil {
		add(p.probeJS(prof, baseURL, entryF, invalidSigs)...)
	}

	// ---- 收尾：去重 + 排序（severity 降序，同类按 URL）----
	result.Findings = dedupeFindings(result.Findings)
	sortFindings(result.Findings)
	result.DurationMS = time.Since(started).Milliseconds()
	return result, nil
}

// probeGraphQL 尝试 introspection
func (p *Pipeline) probeGraphQL(endpoint string) *Finding {
	resp, err := p.prober.Post(endpoint, GraphQLIntrospectionQuery)
	if err != nil {
		return nil
	}
	return GraphQLFinding(resp, endpoint)
}

// probeJS 对入口页面引用的 JS 逐个深挖
func (p *Pipeline) probeJS(prof *EntryProfile, baseURL string, entryF *Finding, invalidSigs []model.InvalidSignature) []Finding {
	var findings []Finding

	scripts := prof.Scripts
	if len(scripts) == 0 {
		return nil
	}
	if len(scripts) > p.opts.MaxJSAssets {
		scripts = scripts[:p.opts.MaxJSAssets]
	}

	for _, jsURL := range scripts {
		resp, err := p.prober.Get(jsURL)
		if err != nil {
			continue
		}
		if isInvalidSignature(resp, invalidSigs) {
			continue
		}
		body := string(resp.Body)

		// 1) 接口提取
		host := hostnameOf(jsURL)
		if endpoints := model.ExtractJSEndpoints(resp.Body, host); len(endpoints) > 0 {
			findings = append(findings, Finding{
				Category:   CatJSEndpoint,
				Severity:   SevMedium,
				URL:        jsURL,
				Title:      "JS 中提取到接口路径",
				Confidence: 0.8,
				Source:     "js_analysis",
				Evidence: Evidence{
					ContentLength: resp.ContentLength,
					Details:       map[string]interface{}{"endpoints": endpoints},
				},
				NextSteps: []NextStep{{
					Action:      "probe",
					Target:      jsURL,
					Description: "逐个测试提取到的接口（鉴权状态、参数注入面）",
				}},
			})
		}

		// 2) 密钥扫描
		findings = append(findings, ScanSecrets(body, jsURL)...)

		// 3) sourcemap 发现
		if mapURL := SourceMapHintFromJS(jsURL, body); mapURL != "" {
			if mresp, err := p.prober.Get(mapURL); err == nil && mresp.StatusCode == 200 &&
				mresp.ContentLength > 64 && strings.Contains(strings.ToLower(string(mresp.Body)), "sourcescontent") {
				findings = append(findings, SourceMapFinding(mapURL, mresp.ContentLength))
			}
		}
	}
	return findings
}

// isSecretibleBody 这类命中模式的响应体值得做密钥扫描
func isSecretibleBody(c Category) bool {
	switch c {
	case CatEnvConfig, CatBackup, CatDebugExposure, CatVCSLeak, CatAPISpec:
		return true
	}
	return false
}

// looksLikeAPISpec 快速判断响应是否像 API 规范
func looksLikeAPISpec(resp *Response) bool {
	ct := strings.ToLower(resp.ContentType)
	if strings.Contains(ct, "html") {
		return false
	}
	body := string(resp.Body)
	return strings.Contains(body, "\"paths\"") || strings.Contains(body, "\"openapi\"") || strings.Contains(body, "\"swagger\"")
}

// isInvalidSignature 命中校准发现的无效签名则丢弃
func isInvalidSignature(resp *Response, sigs []model.InvalidSignature) bool {
	if len(sigs) == 0 {
		return false
	}
	hash := utils.HashMD5(resp.Body)
	for _, s := range sigs {
		if s.StatusCode == resp.StatusCode && s.BodyHash == hash {
			return true
		}
	}
	return false
}

// dedupeFindings 按 (Category, URL, Title) 去重
func dedupeFindings(in []Finding) []Finding {
	seen := make(map[string]bool, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := string(f.Category) + "|" + f.URL + "|" + f.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// sortFindings 按 severity 降序、URL 升序排列
func sortFindings(fs []Finding) {
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0; j-- {
			a, b := fs[j-1], fs[j]
			if a.Severity.Rank() < b.Severity.Rank() ||
				(a.Severity.Rank() == b.Severity.Rank() && a.URL > b.URL) {
				fs[j-1], fs[j] = fs[j], fs[j-1]
				continue
			}
			break
		}
	}
}

func hostnameOf(rawURL string) string {
	s := hostOf(rawURL)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	return s
}
