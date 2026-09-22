package surface

import (
	"strings"
	"testing"
)

// surfaceE2EServer 构造带典型暴露面的测试站点
func surfaceE2EServer(t *testing.T) *testServer {
	t.Helper()
	return newTestServer(map[string]route{
		"/": {
			body: `<html><head><title>ACME Admin</title></head><body>
			       <form><input type="password" name="password"></form>
			       <script src="/app.js"></script></body></html>`,
			contentType: "text/html",
		},
		"/app.js": {
			body:        "fetch(\"/api/v1/users\"); const KEY = \"" + fakeAWSKey() + "\"; //# sourceMappingURL=app.js.map",
			contentType: "application/javascript",
		},
		"/app.js.map": {
			body:        `{"version":3,"sources":["a.js"],"sourcesContent":["var secret=1"]}`,
			contentType: "application/json",
		},
		"/.git/HEAD": {body: "ref: refs/heads/main"},
		"/.env":      {body: "DB_PASSWORD=x\nAPP_ENV=prod\n"},
		"/swagger.json": {
			body: `{"swagger":"2.0","info":{"title":"T"},"paths":{"/users":{"get":{}},"/admin/del":{"post":{}}}}`,
		},
		"/api/v1/users": {body: `{"users":[]}`, contentType: "application/json"},
	})
}

func TestPipelineE2EDiscoversExposures(t *testing.T) {
	srv := surfaceE2EServer(t)
	defer srv.Close()

	pipe, err := NewPipeline(Options{Target: srv.URL, Concurrency: 10, JSAnalysis: true})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	res, err := pipe.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	byTitle := map[string]Finding{}
	for _, f := range res.Findings {
		byTitle[f.Title] = f
	}
	byCat := map[Category]int{}
	for _, f := range res.Findings {
		byCat[f.Category]++
	}

	if byCat[CatVCSLeak] == 0 {
		t.Error("应发现 .git 泄露")
	}
	if byCat[CatEnvConfig] == 0 {
		t.Error("应发现 .env 泄露")
	}
	if byCat[CatAPISpec] == 0 {
		t.Error("应发现 swagger 规范")
	}
	if byCat[CatSecretKey] == 0 {
		t.Error("应发现 JS 中的密钥")
	}
	if byCat[CatJSEndpoint] == 0 {
		t.Error("应发现 JS 接口")
	}
	if _, ok := byTitle["入口画像"]; !ok {
		// 入口画像 title 回退为页面标题
		if _, ok2 := byTitle["ACME Admin"]; !ok2 {
			t.Error("应产生入口画像发现")
		}
	}

	// sourcemap
	if byCat[CatSourceMap] == 0 {
		t.Error("应发现 sourcemap")
	}

	// severity 排序：critical 应在 info 前
	if len(res.Findings) > 1 && res.Findings[0].Severity == SevInfo && res.Findings[len(res.Findings)-1].Severity == SevCritical {
		t.Error("发现应按 severity 降序排列")
	}
}

func TestPipelineE2ESPAFallbackFilteredByCalibration(t *testing.T) {
	srv := newTestServer(map[string]route{
		"/*": {body: "<html>SPA</html>", contentType: "text/html"},
	})
	defer srv.Close()

	pipe, err := NewPipeline(Options{Target: srv.URL, Concurrency: 10})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	res, err := pipe.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Calibration == nil || !res.Calibration.Wildcard {
		t.Fatal("应识别 wildcard")
	}
	// 除入口画像外，模式命中应被校准全部过滤
	modeHits := 0
	for _, f := range res.Findings {
		if f.Source == "pattern" {
			modeHits++
		}
	}
	if modeHits > 0 {
		t.Errorf("SPA 通配站点不应有模式命中, got %d", modeHits)
	}
}

func TestHostnameOfAndHostOf(t *testing.T) {
	if got := hostnameOf("https://api.example.com:8443/v1/x"); got != "api.example.com" {
		t.Errorf("hostnameOf = %q", got)
	}
	if got := hostOf("https://api.example.com:8443/v1/x"); got != "https://api.example.com:8443" {
		t.Errorf("hostOf = %q", got)
	}
}

func TestInlinePathHintsFilterStatic(t *testing.T) {
	body := `var a="/api/v1/users"; var b="/static/app.js"; var c="/logo.png"; var d="/admin/login";`
	hints := inlinePathHints(body, 10)
	joined := strings.Join(hints, ",")
	if !strings.Contains(joined, "/api/v1/users") || !strings.Contains(joined, "/admin/login") {
		t.Errorf("应保留接口路径, got %v", hints)
	}
	if strings.Contains(joined, "app.js") || strings.Contains(joined, "logo.png") {
		t.Errorf("应过滤静态资源, got %v", hints)
	}
}
