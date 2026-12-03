package config

import (
	"os"
	"path/filepath"
	"testing"
)

// v8.3.0 A2/A5（提速降本方案）：strict 包预算与 stable 工具面默认启用——
// 显式 legacy/trimmed 仍被尊重（回退口径）；A4 混合压缩默认翻转在调用点（FlagOrDefault true）。
func TestV830ConfigDefaults(t *testing.T) {
	os.Setenv("ADMIN_PASSWORD", "x-test-9137")
	defer os.Unsetenv("ADMIN_PASSWORD")
	dir := t.TempDir()

	// 空配置 → 新默认 strict/stable
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	c1, err := Load(filepath.Join(dir, "a.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c1.Engine.PackBudgetMode != "strict" {
		t.Fatalf("空配置 PackBudgetMode 应默认 strict（A2），实际 %s", c1.Engine.PackBudgetMode)
	}
	if c1.Engine.ToolMaskMode != "stable" {
		t.Fatalf("空配置 ToolMaskMode 应默认 stable（A5），实际 %s", c1.Engine.ToolMaskMode)
	}

	// v8.3.0 核对轮：example 配置不得与新默认漂移（新部署拷贝 example 后 A2/A5 必须生效）
	cx, err := Load("../../../config.example.json")
	if err != nil {
		t.Fatalf("example 配置应可加载: %v", err)
	}
	if cx.Engine.PackBudgetMode != "strict" || cx.Engine.ToolMaskMode != "stable" {
		t.Fatalf("example 漂移：pack_budget_mode=%s tool_mask_mode=%s（应 strict/stable）", cx.Engine.PackBudgetMode, cx.Engine.ToolMaskMode)
	}
	if cx.Engine.HybridCompaction == nil || !*cx.Engine.HybridCompaction {
		t.Fatal("example 漂移：hybrid_compaction 应为 true（A4）")
	}
	if cx.Engine.ReceiptStructured == nil || !*cx.Engine.ReceiptStructured {
		t.Fatal("example 漂移：receipt_structured 应为 true（C3）")
	}

	// v8.3.1 F2（监控某 tokens 耗尽项目实证 P1）：aux_max_tokens 默认 4096→8192——
	// glm-5.3-flash 思考模式 4096 下 reasoning 吃光预算正文恒空（aux 线系统性空转）
	if c1.LLM.AuxMaxTokens != 8192 {
		t.Fatalf("空配置 AuxMaxTokens 应默认 8192（F2），实际 %d", c1.LLM.AuxMaxTokens)
	}

	// 显式回退值被尊重
	if err := os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"engine":{"pack_budget_mode":"legacy","tool_mask_mode":"trimmed"}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(filepath.Join(dir, "b.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c2.Engine.PackBudgetMode != "legacy" || c2.Engine.ToolMaskMode != "trimmed" {
		t.Fatalf("显式回退值应被尊重: %s/%s", c2.Engine.PackBudgetMode, c2.Engine.ToolMaskMode)
	}
}
