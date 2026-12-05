package engine

// v10.0.0 WEB UI（方案 01-WEB-UI-V1.0 UI-11）：Skill 输入/输出契约字段生产链回归测试。
// v9.9.0 死注入修复：manifest 的 inputs_schema/outputs_schema/timeout_budget 已生成且
// Skill/SkillMeta 结构体已有字段，但 loadManifest 从未合并——Web 技能页与 load_skill 注入
// 均拿不到契约。本测试锁定：manifest → Skill 合并贯通（含 Web 投影）。

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV1000SkillContractMerge(t *testing.T) {
	dir := t.TempDir()
	md := "# skill: io-contract-skill\n\n测试技能正文（契约合并回归）。\n"
	if err := os.WriteFile(filepath.Join(dir, "io-contract-skill.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := `{"count":1,"skills":[{"id":"io-contract-skill","file":"skills/io-contract-skill.md",
		"title":"契约技能","tags":["test"],
		"content_digest":"abc123def456",
		"inputs_schema":{"target":{"type":"string","required":true}},
		"outputs_schema":{"evidence":{"type":"string"}},
		"timeout_budget":300,
		"risk_profile":"probe"}]}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := reg.Get("io-contract-skill")
	if s == nil {
		t.Fatal("技能应加载")
	}
	if s.InputsSchema == nil || s.InputsSchema["target"] == nil {
		t.Fatalf("manifest inputs_schema 必须合并进 Skill（死注入修复），实得 %+v", s.InputsSchema)
	}
	if s.OutputsSchema == nil || s.OutputsSchema["evidence"] == nil {
		t.Fatalf("manifest outputs_schema 必须合并进 Skill，实得 %+v", s.OutputsSchema)
	}
	if s.TimeoutBudget != 300 {
		t.Fatalf("manifest timeout_budget 必须合并进 Skill，实得 %d", s.TimeoutBudget)
	}
	if s.RiskProfile != "probe" {
		t.Fatalf("risk_profile 应为 probe，实得 %q", s.RiskProfile)
	}
}
