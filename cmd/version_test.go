package cmd

import (
	"strings"
	"testing"
)

func TestVersionCommandUsesProductName(t *testing.T) {
	var out strings.Builder
	oldVersion := version
	version = "9.9.9"
	defer func() { version = oldVersion }()

	// 直接走 version 子命令的 Run，避免依赖 cobra 的全局状态
	var found bool
	for _, c := range rootCmd.Commands() {
		if c.Name() == "version" {
			c.SetOut(&out)
			c.Run(c, nil)
			found = true
			break
		}
	}
	if !found {
		t.Fatal("未找到 version 子命令")
	}
	got := out.String()
	if !strings.Contains(got, "exposur 版本 9.9.9") {
		t.Errorf("version 输出不符合预期: %q", got)
	}
	if strings.Contains(got, "DirAI") {
		t.Errorf("version 输出仍含旧品牌名: %q", got)
	}
}
