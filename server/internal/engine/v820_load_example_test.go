package engine

import (
	"os"
	"testing"

	"jiutouniao/internal/config"
)

// v8.2.0 核对：config.example.json 必须可被 Load 消费（开关缺省 active、无字段冲突）。
func TestV820LoadExampleConfig(t *testing.T) {
	os.Setenv("ADMIN_PASSWORD", "x-test-9137")
	defer os.Unsetenv("ADMIN_PASSWORD")
	c, err := config.Load("../../../config.example.json")
	if err != nil {
		t.Fatalf("example 配置应可加载: %v", err)
	}
	if !config.FlagOrDefault(c.Guard.CredExfilGuard, true) {
		t.Fatal("cred_exfil_guard 缺省应 active")
	}
	if !config.FlagOrDefault(c.Engine.ReplayMtime, true) {
		t.Fatal("replay_mtime 缺省应 active")
	}
	if !config.FlagOrDefault(c.Guard.EngineHardDenyUnified, true) {
		t.Fatal("engine_harddeny_unified 缺省应 active")
	}
	if c.Engine.BatchConcurrency < 0 {
		t.Fatal("batch_concurrency 应 ≥0")
	}
}
