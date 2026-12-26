package surface

import (
	"strings"
	"testing"
)

// 测试密钥全部运行时拼接，避免源码中出现完整格式串（触发 secret scanning）
func fakeAWSKey() string { return "AKIA" + "IOSFODNN7EXAMPLE" }
func fakeGHPAT() string  { return "ghp_" + "wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUa" }
func fakeSlackHook() string {
	return "https://hooks.slack.com/" + "services/T00000000/B00000000/abcdefghijklmnopqrstuvwx"
}

var sampleJSWithSecrets = "const awsKey = \"" + fakeAWSKey() + "\";\n" +
	"const gh = \"" + fakeGHPAT() + "\";\n" +
	"const slack = \"" + fakeSlackHook() + "\";\n" +
	"const jwt = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w\";\n" +
	"const db = \"mongodb://admin:supersecret@10.0.0.5:27017/app\";\n" +
	"const pk = \"-----BEGIN RSA PRIVATE KEY-----\";\n" +
	"const internal = \"http://192.168.1.100:8080/api\";\n"

func TestScanSecretsFindsKnownKeys(t *testing.T) {
	findings := ScanSecrets(sampleJSWithSecrets, "http://x.com/app.js")
	wantRules := []string{
		"AWS Access Key ID",
		"GitHub Token (classic)",
		"Slack Webhook",
		"JWT Token",
		"MongoDB URI with password",
		"Private Key Block",
		"Internal IP Disclosure",
	}
	got := map[string]bool{}
	for _, f := range findings {
		got[f.Title] = true
	}
	for _, w := range wantRules {
		if !got[w] {
			t.Errorf("应发现 %s, got %v", w, got)
		}
	}
}

func TestScanSecretsMasksValues(t *testing.T) {
	findings := ScanSecrets("const k=\""+fakeAWSKey()+"\";", "http://x.com/a.js")
	if len(findings) == 0 {
		t.Fatal("应发现 AWS key")
	}
	matched := findings[0].Evidence.Matched
	if strings.Contains(matched, "IOSFODNN7EXAMPLE") {
		t.Errorf("密钥未脱敏: %s", matched)
	}
	if !strings.HasPrefix(matched, "AKIAIO") {
		t.Errorf("脱敏应保留前缀: %s", matched)
	}
}

// 回归测试：Evidence.Details["context"] 不能带回完整密钥
func TestScanSecretsContextIsRedacted(t *testing.T) {
	key := fakeAWSKey()
	findings := ScanSecrets("const k=\""+key+"\";", "http://x.com/a.js")
	if len(findings) == 0 {
		t.Fatal("应发现 AWS key")
	}
	ctx, _ := findings[0].Evidence.Details["context"].(string)
	if ctx == "" {
		t.Fatal("context 不应为空")
	}
	if strings.Contains(ctx, key) {
		t.Errorf("context 泄露了完整密钥: %s", ctx)
	}
	if !strings.Contains(ctx, findings[0].Evidence.Matched) {
		t.Errorf("context 应包含脱敏后的值，got %q (matched=%q)", ctx, findings[0].Evidence.Matched)
	}
}

func TestScanSecretsNoFalsePositiveOnPlainCode(t *testing.T) {
	body := `
	function add(a,b){return a+b}
	const routes = ["/api/users","/api/orders"];
	export default {name:"app"};
	`
	if fs := ScanSecrets(body, "http://x.com/app.js"); len(fs) != 0 {
		t.Errorf("普通代码不应产生密钥发现: %v", fs)
	}
}

func TestMaskSecret(t *testing.T) {
	if got := maskSecret("AKIA" + "IOSFODNN7EXAMPLE"); strings.Contains(got, "IOSFODNN7") {
		t.Errorf("maskSecret = %q, 不应泄露中段", got)
	}
	if got := maskSecret("short"); got != "sh****" {
		t.Errorf("maskSecret(short) = %q", got)
	}
}

func TestParseAPISpecSwagger2(t *testing.T) {
	body := []byte(`{"swagger":"2.0","info":{"title":"Test API","version":"1.0"},"basePath":"/api",
	"paths":{"/users":{"get":{}},"/admin":{"post":{},"delete":{}}}}`)
	spec := ParseAPISpec(body)
	if spec == nil {
		t.Fatal("应解析出 swagger2 规范")
	}
	if spec.Format != "swagger2" {
		t.Errorf("Format = %q", spec.Format)
	}
	if len(spec.Paths) != 3 {
		t.Errorf("应有 3 个操作, got %v", spec.Paths)
	}
	want := map[string]bool{"GET /users": true, "POST /admin": true, "DELETE /admin": true}
	for _, p := range spec.Paths {
		if !want[p] {
			t.Errorf("unexpected operation: %s", p)
		}
	}
}

func TestParseAPISpecOpenAPI3(t *testing.T) {
	body := []byte(`{"openapi":"3.0.0","servers":[{"url":"/v1"}],"paths":{"/ping":{"get":{}}}}`)
	spec := ParseAPISpec(body)
	if spec == nil || spec.Format != "openapi3" {
		t.Fatalf("应解析出 openapi3, got %+v", spec)
	}
	if spec.BaseURL != "/v1" {
		t.Errorf("BaseURL = %q", spec.BaseURL)
	}
}

func TestParseAPISpecRejectsHTML(t *testing.T) {
	if spec := ParseAPISpec([]byte("<html><body>not json</body></html>")); spec != nil {
		t.Error("HTML 不应解析出规范")
	}
}

func TestAPISpecFindingsHighlightsSensitiveOps(t *testing.T) {
	body := []byte(`{"swagger":"2.0","paths":{"/users":{"get":{}},"/admin/export":{"get":{}},"/order":{"post":{}}}}`)
	spec := ParseAPISpec(body)
	findings := APISpecFindings(spec, "http://x.com/swagger.json")
	if len(findings) < 2 {
		t.Fatal("应有总览与敏感操作两条发现")
	}
	var foundSensitive bool
	for _, f := range findings {
		if f.Title == "API 规范中存在高风险敏感操作" {
			foundSensitive = true
		}
	}
	if !foundSensitive {
		t.Error("应标出敏感操作")
	}
}

func TestGraphQLFindingIntrospectionOpen(t *testing.T) {
	body := []byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
	"types":[{"name":"User","fields":[{"name":"id"},{"name":"email"}]}]}}}`)
	f := GraphQLFinding(body, "http://x.com/graphql")
	if f == nil {
		t.Fatal("introspection 开放应产生 finding")
	}
	if f.Severity != SevHigh {
		t.Errorf("Severity = %q", f.Severity)
	}
}

func TestSourceMapHintFromJS(t *testing.T) {
	body := "console.log(1);\n//# sourceMappingURL=app.4f2a.js.map"
	got := SourceMapHintFromJS("http://x.com/static/app.4f2a.js", body)
	want := "http://x.com/static/app.4f2a.js.map"
	if got != want {
		t.Errorf("SourceMapHintFromJS = %q, want %q", got, want)
	}
	if SourceMapHintFromJS("http://x.com/a.js", "no map here") != "" {
		t.Error("无引用应返回空")
	}
}

func TestSortAndDedupeFindings(t *testing.T) {
	in := []Finding{
		{Category: CatEntryProfile, Severity: SevLow, URL: "http://x.com/a", Title: "a"},
		{Category: CatVCSLeak, Severity: SevCritical, URL: "http://x.com/.git/HEAD", Title: "git"},
		{Category: CatVCSLeak, Severity: SevCritical, URL: "http://x.com/.git/HEAD", Title: "git"}, // 重复
	}
	out := dedupeFindings(in)
	if len(out) != 2 {
		t.Fatalf("去重后应为 2 条, got %d", len(out))
	}
	sortFindings(out)
	if out[0].Severity != SevCritical {
		t.Errorf("critical 应排最前, got %s", out[0].Severity)
	}
}
