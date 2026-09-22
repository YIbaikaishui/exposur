package model

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const wildcardBody = "<!doctype html><html><body>SPA fallback page</body></html>"

func wildcardServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(wildcardBody))
	}))
}

func strictServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/admin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("real page"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestCalibrateWildcardDetection(t *testing.T) {
	srv := wildcardServer()
	defer srv.Close()

	cal, err := Calibrate(srv.URL, WithCalibrationProbes(3))
	if err != nil {
		t.Fatalf("校准失败: %v", err)
	}
	if !cal.Wildcard {
		t.Error("通配 200 站点应被识别为 wildcard")
	}
	if len(cal.InvalidSignatures) == 0 {
		t.Fatal("应收集到无效响应签名")
	}
	for _, sig := range cal.InvalidSignatures {
		if sig.BodyHash == "" {
			t.Error("签名缺少 body hash")
		}
	}
}

func TestCalibrateStrictSite(t *testing.T) {
	srv := strictServer()
	defer srv.Close()

	cal, err := Calibrate(srv.URL, WithCalibrationProbes(3))
	if err != nil {
		t.Fatalf("校准失败: %v", err)
	}
	if cal.Wildcard {
		t.Error("严格 404 站点不应被识别为 wildcard")
	}
	// 随机路径全部 404，签名的状态码应为 404
	for _, sig := range cal.InvalidSignatures {
		if sig.StatusCode != 404 {
			t.Errorf("随机路径应返回 404, 实际 %d", sig.StatusCode)
		}
	}
}

func TestCalibrateUnreachableTarget(t *testing.T) {
	// 127.0.0.1:1 上不会有服务监听
	if _, err := Calibrate("http://127.0.0.1:1", WithCalibrationProbes(2), WithCalibrationTimeout(500)); err == nil {
		t.Error("不可达目标应返回错误")
	}
}

func TestIsSoft404(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{"<h1>404 Not Found</h1>", true},
		{"The page you requested was not found", true},
		{"页面不存在", true},
		{"<h1>Dashboard</h1>", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsSoft404([]byte(c.body)); got != c.want {
			t.Errorf("IsSoft404(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}

func TestLooksLikeDirectory(t *testing.T) {
	cases := []struct {
		url  string
		code int
		want bool
	}{
		{"http://x.com/admin/", 200, true},
		{"http://x.com/api", 200, true},
		{"http://x.com/index.php", 200, false},
		{"http://x.com/app.js", 200, false},
		{"http://x.com/missing", 404, false},
		{"http://x.com/error", 500, false},
		{"http://x.com/admin", 403, true},
	}
	for _, c := range cases {
		r := &Result{StatusCode: c.code}
		if got := looksLikeDirectory(c.url, r); got != c.want {
			t.Errorf("looksLikeDirectory(%s, %d) = %v, want %v", c.url, c.code, got, c.want)
		}
	}
}

func TestURLHelpers(t *testing.T) {
	if got := rootURL("http://example.com/a/b"); got != "http://example.com" {
		t.Errorf("rootURL = %q", got)
	}
	if got := rootURL("https://example.com:8443/x"); got != "https://example.com:8443" {
		t.Errorf("rootURL with port = %q", got)
	}
	if got := pathOfURL("http://example.com/admin/x.php?a=1"); got != "/admin/x.php" {
		t.Errorf("pathOfURL = %q", got)
	}
	if got := ensureTrailingSlash("http://example.com/admin"); got != "http://example.com/admin/" {
		t.Errorf("ensureTrailingSlash = %q", got)
	}
	if got := hostnameOf("https://api.example.com:443/v1"); got != "api.example.com" {
		t.Errorf("hostnameOf = %q", got)
	}
}
