package model

import (
	"reflect"
	"testing"
)

func TestExtractJSEndpointsQuotedPaths(t *testing.T) {
	body := []byte("fetch(\"/api/v1/user/list\");" +
		"const routes = ['/admin', \"/login\", `/graphql`];" +
		"axios.post('/api/v1/login', {});" +
		"endpoints: [\"/api/oauth/token\", \"/internal/metrics\"];")
	got := ExtractJSEndpoints(body, "example.com")
	want := []string{
		"/api/v1/user/list",
		"/admin",
		"/login",
		"/graphql",
		"/api/v1/login",
		"/api/oauth/token",
		"/internal/metrics",
	}
	assertSameSet(t, got, want)
}

func TestExtractJSEndpointsTemplateVars(t *testing.T) {
	body := []byte("const url = `/api/user/${id}/profile`; const p = `/api/item/${this.id}/detail?x=1`;")
	got := ExtractJSEndpoints(body, "example.com")
	want := []string{"/api/user/1/profile", "/api/item/1/detail?x=1"}
	assertSameSet(t, got, want)
}

func TestExtractJSEndpointsSameHostFilter(t *testing.T) {
	body := []byte(`
		var a = "https://example.com/api/same-host";
		var b = "https://cdn.other.com/lib/tracker.js";
		var c = "//example.com/api/protocol-relative";
	`)
	got := ExtractJSEndpoints(body, "example.com")
	// 同源保留，第三方域名过滤
	want := []string{"/api/same-host", "/api/protocol-relative"}
	assertSameSet(t, got, want)
}

func TestExtractJSEndpointsStaticAssetsFiltered(t *testing.T) {
	body := []byte(`
		["/static/app.4f2a.js", "/assets/logo.png", "/style/main.css",
		 "/fonts/ Inter.woff2", "/_next/static/chunks/main-abc.js",
		 "/robots.txt", "/favicon.ico", "/api/real-endpoint"]
	`)
	got := ExtractJSEndpoints(body, "example.com")
	want := []string{"/api/real-endpoint"}
	assertSameSet(t, got, want)
}

func TestExtractJSEndpointsNoiseRejected(t *testing.T) {
	body := []byte(`
		var x = "/*";
		var y = "/";
		var z = "//protocol-relative";
		var w = "/path with space";
		var u = "/quote\"rejected";
	`)
	got := ExtractJSEndpoints(body, "example.com")
	if len(got) != 0 {
		t.Errorf("噪音应被全部过滤, got %v", got)
	}
}

func TestNormalizeJSEndpoint(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		want   string
		wantOK bool
	}{
		{"/api/v1/users", "example.com", "/api/v1/users", true},
		{"https://example.com/api/users?x=1", "example.com", "/api/users?x=1", true},
		{"https://other.com/api/users", "example.com", "", false},
		{"/app.js", "example.com", "", false},
		{"/", "example.com", "", false},
		{"//cdn.com/x", "example.com", "", false},
	}
	for _, c := range cases {
		got, ok := normalizeJSEndpoint(c.in, c.host)
		if ok != c.wantOK || (ok && got != c.want) {
			t.Errorf("normalizeJSEndpoint(%q, %q) = (%q, %v), want (%q, %v)", c.in, c.host, got, ok, c.want, c.wantOK)
		}
	}
}

func TestIsJSContent(t *testing.T) {
	cases := []struct {
		ct   string
		url  string
		want bool
	}{
		{"application/javascript; charset=utf-8", "http://x.com/bundle", true},
		{"text/html", "http://x.com/app.js", true},
		{"text/html", "http://x.com/index.html", false},
		{"application/json", "http://x.com/api", false},
	}
	for _, c := range cases {
		if got := IsJSContent(c.ct, c.url); got != c.want {
			t.Errorf("IsJSContent(%q, %q) = %v, want %v", c.ct, c.url, got, c.want)
		}
	}
}

func TestFullWordlistExtensions(t *testing.T) {
	s := NewScanner("http://x.com")
	s.Wordlist = []string{"admin", "index.php", "api"}
	s.Extensions = []string{"php", "bak", ".zip"}

	words := s.fullWordlist()
	want := map[string]bool{
		"admin":     true,
		"admin.php": true,
		"admin.bak": true,
		"admin.zip": true,
		"index.php": true,
		"api":       true,
		"api.php":   true,
		"api.bak":   true,
		"api.zip":   true,
	}
	if len(words) != len(want) {
		t.Fatalf("fullWordlist 数量 = %d, want %d: %v", len(words), len(want), words)
	}
	for _, w := range words {
		if !want[w] {
			t.Errorf("unexpected word: %q", w)
		}
	}
}

func assertSameSet(t *testing.T, got, want []string) {
	t.Helper()
	gm := make(map[string]int, len(got))
	for _, v := range got {
		gm[v]++
	}
	wm := make(map[string]int, len(want))
	for _, v := range want {
		wm[v]++
	}
	if !reflect.DeepEqual(gm, wm) {
		t.Errorf("endpoints = %v, want %v", got, want)
	}
}
