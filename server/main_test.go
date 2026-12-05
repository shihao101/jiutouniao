package main

import (
	"os"
	"path/filepath"
	"testing"
)

// findCslimBin 在 PATH 中探测 cslim CLI；未安装返回空（fail-open）。
// BUG-V101-001 回归：cslim 接线必须位于编排器初始化成功之后的无条件路径上，
// 本测试锁定探测函数行为本身；接线位置由构建 + 启动日志实证（Phase 8 终验）。
func TestFindCslimBin(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "cslim")
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		got := findCslimBin()
		if got != p {
			t.Fatalf("findCslimBin()=%q want %q", got, p)
		}
	})
	t.Run("missing fail-open", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if got := findCslimBin(); got != "" {
			t.Fatalf("expected empty for empty PATH, got %q", got)
		}
	})
	t.Run("dir is not binary", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "cslim"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		if got := findCslimBin(); got != "" {
			t.Fatalf("directory must not match, got %q", got)
		}
	})
}
