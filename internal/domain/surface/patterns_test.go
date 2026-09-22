package surface

import (
	"strings"
	"testing"
)

func TestPatternShouldReport(t *testing.T) {
	gitHEAD := BuiltinPatterns[0]
	if gitHEAD.Path != "/.git/HEAD" {
		t.Fatalf("模式库首条应为 /.git/HEAD, got %s", gitHEAD.Path)
	}

	cases := []struct {
		name   string
		status int
		length int64
		body   string
		want   bool
	}{
		{"命中 ref 头", 200, 21, "ref: refs/heads/main\n", true},
		{"状态码不符", 404, 21, "ref: refs/heads/main", false},
		{"内容不含关键字", 200, 20, "not found page", false},
	}
	for _, c := range cases {
		got := gitHEAD.ShouldReport(c.status, c.length, strings.ToLower(c.body), "")
		if got != c.want {
			t.Errorf("%s: ShouldReport = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPatternContentLengthBounds(t *testing.T) {
	var heapdump *Pattern
	for i := range BuiltinPatterns {
		if BuiltinPatterns[i].Path == "/actuator/heapdump" {
			heapdump = &BuiltinPatterns[i]
			break
		}
	}
	if heapdump == nil {
		t.Fatal("模式库应包含 /actuator/heapdump")
	}
	if heapdump.ShouldReport(200, 2048, "", "") {
		t.Error("heapdump 小于 1MB 不应命中")
	}
	if !heapdump.ShouldReport(200, 2<<20, "", "") {
		t.Error("heapdump 大于 1MB 应命中")
	}
}

func TestPatternNextStepsGenerated(t *testing.T) {
	for _, p := range BuiltinPatterns {
		steps := p.NextStepsFor("http://x.com" + p.Path)
		switch p.Category {
		case CatVCSLeak, CatAPISpec, CatEnvConfig, CatBackup, CatDebugExposure, CatSecretKey, CatSourceMap:
			if len(steps) == 0 {
				t.Errorf("类别 %s 的模式 %s 应生成 next_steps", p.Category, p.Path)
			}
		}
	}
}

func TestPatternLibrarySanity(t *testing.T) {
	if len(BuiltinPatterns) < 100 {
		t.Fatalf("高价值模式库规模应 >= 100, got %d", len(BuiltinPatterns))
	}
	seen := make(map[string]bool)
	for _, p := range BuiltinPatterns {
		if seen[p.Path] {
			t.Errorf("重复模式: %s", p.Path)
		}
		seen[p.Path] = true
		if !strings.HasPrefix(p.Path, "/") {
			t.Errorf("模式必须以 / 开头: %s", p.Path)
		}
		if p.Title == "" {
			t.Errorf("模式缺少标题: %s", p.Path)
		}
	}
}
