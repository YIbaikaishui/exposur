package surface

import (
	"crypto/tls"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// EntryProfile 入口画像：协议、重定向链、标题、指纹、登录页、TLS
type EntryProfile struct {
	BaseURL       string            `json:"base_url"`
	FinalURL      string            `json:"final_url"`
	Protocol      string            `json:"protocol"`
	StatusCode    int               `json:"status_code"`
	Title         string            `json:"title,omitempty"`
	Server        string            `json:"server,omitempty"`
	PoweredBy     string            `json:"powered_by,omitempty"`
	TechStack     []string          `json:"tech_stack,omitempty"`
	RedirectChain []string          `json:"redirect_chain,omitempty"`
	LoginPage     bool              `json:"login_page"`
	FaviconURL    string            `json:"favicon_url,omitempty"`
	Scripts       []string          `json:"scripts,omitempty"`      // 页面引用的 JS（绝对 URL）
	InlineHints   []string          `json:"inline_hints,omitempty"` // HTML 中出现的疑似接口路径
	TLS           *TLSInfo          `json:"tls,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
}

// TLSInfo HTTPS 证书概要
type TLSInfo struct {
	Issuer   string    `json:"issuer,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	DNSNames []string  `json:"dns_names,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
	Expired  bool      `json:"expired"`
	SelfSign bool      `json:"self_signed,omitempty"`
}

var (
	titleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	scriptRe    = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	loginHintRe = regexp.MustCompile(`(?i)(name=["']?password|type=["']?password|登录|后台|sign\s?in|log\s?in)`)
	faviconRe   = regexp.MustCompile(`(?is)<link[^>]+rel=["'](?:shortcut )?icon["'][^>]*href=["']([^"']+)["']`)
)

// ProbeEntry 对目标做入口画像探测
func (p *Prober) ProbeEntry(rawURL string) (*EntryProfile, *Finding, error) {
	resp, err := p.Get(rawURL)
	if err != nil {
		// http→https 回退探测
		if strings.HasPrefix(rawURL, "http://") {
			https := "https://" + strings.TrimPrefix(rawURL, "http://")
			if resp2, err2 := p.Get(https); err2 == nil {
				resp = resp2
				rawURL = https
			} else {
				return nil, nil, err
			}
		} else {
			return nil, nil, err
		}
	}

	prof := &EntryProfile{
		BaseURL:       rawURL,
		FinalURL:      resp.FinalURL,
		StatusCode:    resp.StatusCode,
		Server:        resp.Headers.Get("Server"),
		PoweredBy:     resp.Headers.Get("X-Powered-By"),
		Headers:       flattenHeaders(resp.Headers),
		RedirectChain: resp.RedirectChain,
	}

	bodyStr := string(resp.Body)
	if m := titleRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		prof.Title = strings.TrimSpace(cleanText(m[1]))
	}
	prof.LoginPage = loginHintRe.MatchString(bodyStr)
	if faviconRe.MatchString(bodyStr) {
		prof.FaviconURL = faviconRe.FindStringSubmatch(bodyStr)[1]
	}
	prof.Scripts = extractScripts(bodyStr, rawURL)
	prof.InlineHints = inlinePathHints(bodyStr, 20)

	if strings.HasPrefix(resp.URL, "https://") {
		if tlsInfo := probeTLS(strings.TrimPrefix(resp.URL, "https://")); tlsInfo != nil {
			prof.TLS = tlsInfo
		}
	}

	// 生成 info 级 Finding：入口画像是 agent 决策的分支依据
	f := &Finding{
		Category:   CatEntryProfile,
		Severity:   SevInfo,
		URL:        prof.FinalURL,
		Title:      firstNonEmpty(prof.Title, "入口画像"),
		Confidence: 1.0,
		Source:     "entry",
		StatusCode: resp.StatusCode,
		Evidence: Evidence{
			StatusCode:    resp.StatusCode,
			ContentLength: resp.ContentLength,
			Details: map[string]interface{}{
				"server":       prof.Server,
				"title":        prof.Title,
				"login_page":   prof.LoginPage,
				"scripts":      prof.Scripts,
				"inline_hints": prof.InlineHints,
				"final_url":    prof.FinalURL,
			},
		},
		NextSteps: entryNextSteps(prof),
	}
	return prof, f, nil
}

func entryNextSteps(prof *EntryProfile) []NextStep {
	var steps []NextStep
	if prof.LoginPage {
		steps = append(steps, NextStep{
			Action:      "probe",
			Target:      prof.FinalURL,
			Description: "登录页：测试默认口令 / 认证绕过 / 密码找回逻辑",
		})
	}
	for _, s := range prof.Scripts {
		steps = append(steps, NextStep{
			Action:      "fetch",
			Target:      s,
			Description: "JS 静态分析：提取接口、密钥、sourcemap 引用",
		})
	}
	if prof.TLS != nil && (prof.TLS.Expired || prof.TLS.SelfSign) {
		steps = append(steps, NextStep{
			Action:      "probe",
			Target:      prof.FinalURL,
			Description: "证书过期/自签名：可能存在同证书的其他内部资产",
		})
	}
	return steps
}

// probeTLS 直接握手取证书信息（不依赖页面请求）
func probeTLS(hostWithPath string) *TLSInfo {
	host := hostWithPath
	if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i]
	}
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	conn, err := tls.Dial("tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	c := certs[0]
	info := &TLSInfo{
		Subject:  c.Subject.CommonName,
		DNSNames: c.DNSNames,
		NotAfter: c.NotAfter,
		Expired:  time.Now().After(c.NotAfter),
	}
	if c.Issuer.CommonName == c.Subject.CommonName {
		info.SelfSign = true
		info.Issuer = c.Issuer.CommonName
	}
	return info
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k := range h {
		out[k] = h.Get(k)
	}
	return out
}

// extractScripts 从 HTML 提取 script src 并转为绝对 URL
func extractScripts(body, baseURL string) []string {
	matches := scriptRe.FindAllStringSubmatch(body, -1)
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		src := strings.TrimSpace(m[1])
		if src == "" || strings.HasPrefix(src, "data:") {
			continue
		}
		abs := absolutize(src, baseURL)
		if abs == "" || seen[abs] || len(out) >= 8 {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
	}
	return out
}

var inlinePathRe = regexp.MustCompile(`["'` + "`" + `](/[a-zA-Z0-9_\-/]{2,60}(?:\.json|/)[a-zA-Z0-9_\-/]*)["'` + "`" + `]`)

// inlinePathHints 从 HTML 中提取疑似接口路径（供 Agent 参考）
func inlinePathHints(body string, limit int) []string {
	matches := inlinePathRe.FindAllStringSubmatch(body, -1)
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		p := m[1]
		if seen[p] || isStaticAssetPath(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func cleanText(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
