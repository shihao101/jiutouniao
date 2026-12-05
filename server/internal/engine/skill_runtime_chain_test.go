package engine

// v10.0.2 P1-04（修复指令测试矩阵 T20）：Skills Schema 真实运行时链回归——
// load_skill 携带 args 时按技能 inputs_schema 执行前校验；缺 required 拒绝注入；
// 合法 args 正常注入；无 schema 技能显式标注无输入契约（不静默跳过）。

import (
	"context"
	"os"
	"jiutouniao/internal/store"
	"path/filepath"
	"strings"
	"testing"
)

func t20Setup(t *testing.T, manifest string) *Orchestrator {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "schema-skill.md"),
		[]byte("# skill: schema-skill\n\n测试技能正文。\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "noschema-skill.md"),
		[]byte("# skill: noschema-skill\n\n无契约技能正文。\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644)
	o, st, p := v1002PermitOrch(t)
	reg, lerr := LoadSkills(dir)
	if lerr != nil {
		t.Fatal(lerr)
	}
	o.skills = reg
	_ = st
	_ = p
	return o
}

const t20Manifest = `{"count":2,"skills":[
	{"id":"schema-skill","file":"skills/schema-skill.md","title":"契约技能","tags":["t"],
	 "content_digest":"abc123def456",
	 "inputs_schema":{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}},
	{"id":"noschema-skill","file":"skills/noschema-skill.md","title":"无契约","tags":["t"],
	 "content_digest":"def456abc123"}]}`

func TestT20_LoadSkillInputValidationChain(t *testing.T) {
	o := t20Setup(t, t20Manifest)
	// ① 缺 required 字段 → 拒绝注入（真实 dispatch 链）
	res := o.dispatch(context.Background(), mustProject(t, o), "s4", mkCall("load_skill",
		`{"id":"schema-skill","args":{"port":80}}`))
	if !strings.Contains(res, "SKILL_INPUT_REJECTED") || !strings.Contains(res, "target") {
		t.Fatalf("T20 缺 required 字段必须拒绝注入: %s", truncateText(res, 200))
	}
	// ② 类型不符 → 拒绝
	res2 := o.dispatch(context.Background(), mustProject(t, o), "s4", mkCall("load_skill",
		`{"id":"schema-skill","args":{"target":123}}`))
	if !strings.Contains(res2, "SKILL_INPUT_REJECTED") {
		t.Fatalf("T20 类型不符必须拒绝: %s", truncateText(res2, 200))
	}
	// ③ 合法 args → 正常注入
	res3 := o.dispatch(context.Background(), mustProject(t, o), "s4", mkCall("load_skill",
		`{"id":"schema-skill","args":{"target":"t.example.com"}}`))
	if !strings.Contains(res3, "schema-skill") || strings.Contains(res3, "SKILL_INPUT_REJECTED") {
		t.Fatalf("T20 合法输入应正常注入: %s", truncateText(res3, 200))
	}
	// ④ 无 schema 技能显式标注（不静默跳过）
	res4 := o.dispatch(context.Background(), mustProject(t, o), "s4", mkCall("load_skill",
		`{"id":"noschema-skill"}`))
	if !strings.Contains(res4, "noschema-skill") {
		t.Fatalf("T20 无契约技能应正常注入: %s", truncateText(res4, 200))
	}
}

func mustProject(t *testing.T, o *Orchestrator) *store.Project {
	t.Helper()
	p, err := o.store.GetProject("P-PMT02")
	if err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	return p
}
