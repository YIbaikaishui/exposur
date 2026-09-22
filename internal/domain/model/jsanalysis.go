package model

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// JS 提取相关常量
const (
	// jsEndpointLimit 单次扫描从 JS 中提取的接口上限，防止异常文件撑爆扫描量
	jsEndpointLimit = 300
	// jsMinPathLen 有效路径最短期盼（不含查询）
	jsMinPathLen = 2
)

var (
	// 引号包裹的绝对路径："/api/v1/user"、'/admin'、`/graphql`
	quotedPathRe = regexp.MustCompile("[\"'`](/[^\"'`\\r\\n]{1,256})[\"'`]")
	// 完整 URL：https://cdn.example.com/lib/app.1234.js
	absURLRe = regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+(?::\d+)?/[^\s"'` + "`" + `\\)\]]{1,256}`)
	// 关键字后跟的相对路径：fetch("api/list")、url: 'v1/ping'
	keywordRelRe = regexp.MustCompile(`(?i)\b(?:url|uri|path|endpoint|href|action|fetch|ajax)\s*[:=(]\s*["'` + "`" + `]([a-zA-Z0-9_\-][a-zA-Z0-9_\-/\.]{1,120})["'` + "`" + `]`)
	// 模板变量占位：${id} → 1
	templateVarRe = regexp.MustCompile(`\$\{[^}]*\}`)

	// 不作为接口追加进字典的静态资源扩展名
	staticExtRe = regexp.MustCompile(`(?i)\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|txt|xml|mp4|webm|mp3|pdf|zip|gz)$`)
)

// ExtractJSEndpoints 从 JavaScript 源码中提取可能的接口路径。
// 仅返回与 host 同源的绝对路径或以 / 开头的根路径；相对路径按调用方上下文处理。
func ExtractJSEndpoints(body []byte, host string) []string {
	src := templateVarRe.ReplaceAllString(string(body), "1")

	seen := make(map[string]bool)
	endpoints := make([]string, 0, 64)

	add := func(p string) {
		if candidate, ok := normalizeJSEndpoint(p, host); ok && !seen[candidate] {
			seen[candidate] = true
			endpoints = append(endpoints, candidate)
		}
	}

	for _, m := range absURLRe.FindAllStringSubmatch(src, -1) {
		add(m[0])
	}
	for _, m := range quotedPathRe.FindAllStringSubmatch(src, -1) {
		add(m[1])
	}
	for _, m := range keywordRelRe.FindAllStringSubmatch(src, -1) {
		add("/" + strings.TrimPrefix(m[1], "/"))
	}

	if len(endpoints) > jsEndpointLimit {
		endpoints = endpoints[:jsEndpointLimit]
	}
	return endpoints
}

// normalizeJSEndpoint 校验并规整一个候选路径，返回 (规范化路径, 是否有效)
func normalizeJSEndpoint(candidate, host string) (string, bool) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return "", false
	}

	// 完整 URL → 提取 path，仅保留同源
	if strings.HasPrefix(candidate, "http://") || strings.HasPrefix(candidate, "https://") || strings.HasPrefix(candidate, "//") {
		if strings.HasPrefix(candidate, "//") {
			candidate = "http:" + candidate
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", false
		}
		if host != "" && !strings.EqualFold(u.Hostname(), host) {
			return "", false
		}
		candidate = u.RequestURI()
	}

	path, query := candidate, ""
	if i := strings.IndexAny(candidate, "?#"); i >= 0 {
		path, query = candidate[:i], candidate[i:]
	}

	// 基本形态过滤
	if !strings.HasPrefix(path, "/") || len(path) < jsMinPathLen+1 {
		return "", false
	}
	if strings.HasPrefix(path, "//") {
		return "", false
	}
	for _, bad := range []string{" ", "*", "<", ">", `"`, "'", "`", "\\", "{", "}"} {
		if strings.Contains(path, bad) {
			return "", false
		}
	}
	if staticExtRe.MatchString(path) {
		return "", false
	}
	if path == "/" {
		return "", false
	}
	return path + query, true
}

// IsJSContent 判断响应是否为 JavaScript
func IsJSContent(contentType, targetURL string) bool {
	if strings.Contains(strings.ToLower(contentType), "javascript") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(targetURL), ".js")
}

// SortEndpoints 让输出稳定（测试与 JSON 输出可预期）
func SortEndpoints(endpoints []string) {
	sort.Strings(endpoints)
}
