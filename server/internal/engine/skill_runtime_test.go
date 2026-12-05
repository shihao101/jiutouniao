package engine

// v10.0.1 P1-04（方案 §2.7）Skills Schema 运行时校验回归测试：
//   W-A 真实技能库 153 个技能全量 Schema 结构校验通过（加载时不合格即不可路由）。
//   W-B 非法 Schema 技能（required 非数组/类型未知名）→ 加载即拒（不可进入 Get/Bundle 路由）。
//   W-C 输入参数执行前校验：缺 required 字段拒绝；类型不符拒绝。
//   W-D timeout_budget 边界校验（负值/超 24h 拒绝）。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWA_RealSkillsSchemaFull W-A：仓库真实技能库全量通过 Schema 结构校验。
func TestWA_RealSkillsSchemaFull(t *testing.T) {
	skillDir := filepath.Join("..", "..", "..", "skills")
	if _, serr := os.Stat(skillDir); serr != nil {
		t.Skipf("仓库 skills 目录不可达: %v", serr)
	}
	reg, err := LoadSkills(skillDir)
	if err != nil {
		t.Fatalf("LoadSkills 失败: %v", err)
	}
	if len(reg.skills) < 100 {
		t.Fatalf("真实技能库应 ≥100，实得 %d", len(reg.skills))
	}
	for id, sk := range reg.skills {
		if err := skillSchemaValidate(sk.InputsSchema); err != nil {
			t.Fatalf("技能 %s inputs_schema 结构非法: %v", id, err)
		}
		if err := skillSchemaValidate(sk.OutputsSchema); err != nil {
			t.Fatalf("技能 %s outputs_schema 结构非法: %v", id, err)
		}
	}
}

// TestWB_InvalidSchemaUnroutable W-B：非法 Schema 技能加载即拒、不可路由。
func TestWB_InvalidSchemaUnroutable(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "bad-schema-skill.md"),
		[]byte("# skill: bad-schema-skill\n\n非法技能正文。\n"), 0o644)
	manifest := `{"count":1,"skills":[{"id":"bad-schema-skill","file":"skills/bad-schema-skill.md",
		"title":"非法","tags":["t"],
		"content_digest":"abc123def456",
		"inputs_schema":{"properties":{"target":{"type":"unknown-type-name"}}}}]}`
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644)
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Get("bad-schema-skill") != nil {
		t.Fatal("W-B 非法 Schema 技能必须不可路由（Get 返回 nil）")
	}
}

// TestWC_ValidateSkillInputs W-C：执行前输入校验（required 缺失/类型不符拒绝）。
func TestWC_ValidateSkillInputs(t *testing.T) {
	sk := &Skill{ID: "io-check", InputsSchema: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{"type": "string"},
			"port":   map[string]any{"type": "number"},
		},
		"required": []any{"target"},
	}}
	if err := ValidateSkillInputs(sk, map[string]any{"port": 80.0}); err == nil ||
		!strings.Contains(err.Error(), "target") {
		t.Fatalf("W-C 缺 required 字段必须拒绝: %v", err)
	}
	if err := ValidateSkillInputs(sk, map[string]any{"target": 123.0}); err == nil {
		t.Fatal("W-C 类型不符必须拒绝")
	}
	if err := ValidateSkillInputs(sk, map[string]any{"target": "t.example.com", "port": 443.0}); err != nil {
		t.Fatalf("W-C 合法输入应通过: %v", err)
	}
}

// TestWD_TimeoutBudgetBounds W-D：timeout_budget 越界技能拒绝。
func TestWD_TimeoutBudgetBounds(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "huge-timeout-skill.md"),
		[]byte("# skill: huge-timeout-skill\n\n超预算技能正文。\n"), 0o644)
	manifest := `{"count":1,"skills":[{"id":"huge-timeout-skill","file":"skills/huge-timeout-skill.md",
		"title":"超时","tags":["t"],"content_digest":"abc123def456","timeout_budget":90000}]}`
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644)
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Get("huge-timeout-skill") != nil {
		t.Fatal("W-D timeout_budget 超 24h 技能必须不可路由")
	}
}
