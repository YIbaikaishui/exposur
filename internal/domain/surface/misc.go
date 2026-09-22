package surface

import (
	"net/url"
	"regexp"
	"strings"
)

// mustCompileFold 编译一个大小写不敏感的正则（(?i) 前缀）
func mustCompileFold(pat string) *regexp.Regexp {
	return regexp.MustCompile("(?i)" + pat)
}

// absolutize 把可能为相对的 URL 转为绝对 URL
func absolutize(href, baseURL string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "javascript:") || strings.HasPrefix(href, "data:") {
		return ""
	}
	if strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") {
		return href
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

var staticAssetExtRe = mustCompileFold(`\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|txt|xml|mp4|webm|mp3|pdf|zip|gz|rar)$`)

// isStaticAssetPath 判断是否为静态资源路径
func isStaticAssetPath(p string) bool {
	return staticAssetExtRe.MatchString(p)
}

// hostOf 提取 URL 的 scheme://host
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Scheme + "://" + u.Host
}
