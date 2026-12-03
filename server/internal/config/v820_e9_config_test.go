package config

import (
	"os"
	"path/filepath"
	"testing"
)

// v8.2.0 E9（三视角审计·工程 F 组配置语义）：
// ① MaxRetries 显式负值=禁用重试（原 <=0 归一 4 吞掉语义）；
// ② PackSummaryCap 负值=不设顶直通（原 <0→0→800）；0/缺省=默认 800；
// ③ host_gate 两项补 applyDefaults（5/2）。
func TestV820E9ConfigZeroSemantics(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"llm":{"max_retries":-1},"engine":{"pack_summary_cap":-1}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Setenv("ADMIN_PASSWORD", "test-pass-9137")
	defer os.Unsetenv("ADMIN_PASSWORD")
	c, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.LLM.MaxRetries != -1 {
		t.Fatalf("显式负值 MaxRetries 应直通（禁用重试语义），实际 %d", c.LLM.MaxRetries)
	}
	if c.Engine.PackSummaryCap != -1 {
		t.Fatalf("负值 PackSummaryCap 应直通（不设顶），实际 %d", c.Engine.PackSummaryCap)
	}
	if c.Guard.HostGateMinHosts != 5 || c.Guard.HostReachabilityMinAttempts != 2 {
		t.Fatalf("host_gate 默认应为 5/2，实际 %d/%d", c.Guard.HostGateMinHosts, c.Guard.HostReachabilityMinAttempts)
	}
	// 缺省路径：0 → 默认
	cfgPath2 := filepath.Join(dir, "c2.json")
	if err := os.WriteFile(cfgPath2, []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(cfgPath2)
	if err != nil {
		t.Fatal(err)
	}
	if c2.LLM.MaxRetries != 4 || c2.Engine.PackSummaryCap != 800 {
		t.Fatalf("缺省应归默认 4/800，实际 %d/%d", c2.LLM.MaxRetries, c2.Engine.PackSummaryCap)
	}
}
