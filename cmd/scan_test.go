package cmd

import "testing"

func TestIsNonWordlistFile(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"user-agents.txt", true},
		{"403_blacklist.txt", true},
		{"500_blacklist.txt", true},
		{"common.txt", false},
		{"dicc.txt", false},
		{"paths.txt", false},
		{"user-agent.txt", false}, // 只精确排除已知文件名
	}
	for _, c := range cases {
		if got := isNonWordlistFile(c.name); got != c.want {
			t.Errorf("isNonWordlistFile(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}
