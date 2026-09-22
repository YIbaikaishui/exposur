package model

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// scanTestServer 构造一个带 JS 接口与目录结构的测试站点（精确路径匹配）
func scanTestServer() *httptest.Server {
	jsBody := `
		fetch("/api/secret");
		import("/admin/panel");
		const external = "https://cdn.other.com/lib.js";
		var img = "/static/logo.png";
	`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(jsBody))
		case "/api/secret":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("secret data"))
		case "/admin":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin index"))
		case "/admin/":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin dir"))
		case "/admin/panel":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin panel"))
		default:
			http.NotFound(w, r)
		}
	}))
}

func hasResultURL(results []Result, suffix string) bool {
	for _, r := range results {
		if strings.HasSuffix(strings.TrimSuffix(r.URL, "/"), suffix) {
			return true
		}
	}
	return false
}

func TestScannerJSEndpointDiscovery(t *testing.T) {
	srv := scanTestServer()
	defer srv.Close()

	s := NewScanner(srv.URL,
		WithWordlist([]string{"/app.js", "/admin/panel"}),
		WithConcurrency(4),
		WithMaxDepth(0), // 关闭目录递归，隔离 JS 提取行为
	)
	results := s.Start()

	if !hasResultURL(results, "/app.js") {
		t.Fatalf("应命中字典中的 /app.js, got %v", resultURLs(results))
	}

	var jsResult *Result
	for i := range results {
		if strings.HasSuffix(results[i].URL, "/app.js") {
			jsResult = &results[i]
			break
		}
	}
	if jsResult == nil || len(jsResult.JSEndpoints) == 0 {
		t.Fatal("/app.js 结果应附带提取到的 JS 接口")
	}

	// 关键断言：JS 中引用的 /api/secret 不在字典里，应被回灌扫描发现
	if !hasResultURL(results, "/api/secret") {
		t.Errorf("JS 接口 /api/secret 应被发现, got %v", resultURLs(results))
	}
	// 外部域名与静态资源不应进入扫描
	if hasResultURL(results, "other.com") || hasResultURL(results, "/static/logo.png") {
		t.Errorf("第三方域名/静态资源不应被扫描, got %v", resultURLs(results))
	}
}

func TestScannerRecursion(t *testing.T) {
	srv := scanTestServer()
	defer srv.Close()

	s := NewScanner(srv.URL,
		WithWordlist([]string{"/admin/panel", "/nowhere"}),
		WithConcurrency(4),
		WithMaxDepth(1), // 允许发现 /admin 后递归 /admin/xx
		WithJSAnalysis(false),
	)
	results := s.Start()

	if !hasResultURL(results, "/admin/panel") {
		t.Errorf("递归扫描应发现 /admin/panel, got %v", resultURLs(results))
	}
	if hasResultURL(results, "/nowhere") {
		t.Errorf("不存在的路径不应出现在结果中, got %v", resultURLs(results))
	}
}

func TestScannerCalibrationFiltersWildcard(t *testing.T) {
	srv := wildcardServer()
	defer srv.Close()

	cal, err := Calibrate(srv.URL, WithCalibrationProbes(3))
	if err != nil {
		t.Fatalf("校准失败: %v", err)
	}

	s := NewScanner(srv.URL,
		WithWordlist([]string{"/whatever-a", "/whatever-b"}),
		WithConcurrency(2),
		WithMaxDepth(0),
		WithJSAnalysis(false),
		WithInvalidSignatures(cal.InvalidSignatures),
	)
	results := s.Start()

	if len(results) != 0 {
		t.Errorf("wildcard 响应应被校准签名全部过滤, got %v", resultURLs(results))
	}
}

func resultURLs(results []Result) []string {
	urls := make([]string, 0, len(results))
	for _, r := range results {
		urls = append(urls, r.URL)
	}
	return urls
}
