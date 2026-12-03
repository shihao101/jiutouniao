package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v870SkillSource(t *testing.T, dir string) *SkillRegistry {
	t.Helper()
	mk := func(id, body string, tags ...string) string {
		fm := "---\nid: " + id + "\ntitle: " + id + "\ntags: \"s4\"\n---\n"
		return fm + body + "\n"
	}
	files := map[string]string{
		"java-deser-playbook":         mk("java-deser-playbook", "DESER-BODY"),
		"spring-family":               mk("spring-family", "SPRING-BODY"),
		"identity-bootstrapping":      mk("identity-bootstrapping", "IDENT-BODY"),
		"authz-diff":                  mk("authz-diff", "AUTHZ-BODY"),
		"session-management":          mk("session-management", "SESS-BODY"),
		"upload-bypass":               mk("upload-bypass", "UPLOAD-BODY"),
		"evidence-standard":           mk("evidence-standard", "EVSTD-BODY"),
		"capability-primitive-search": mk("capability-primitive-search", "PRIM-BODY"),
		"channel-first":               mk("channel-first", "CHAN-BODY"),
		"unrelated-skill":             mk("unrelated-skill", "OTHER-BODY"),
		"llm-top10":                   mk("llm-top10", "LLM-BODY"),
	}
	for id, body := range files {
		_ = os.WriteFile(filepath.Join(dir, id+".md"), []byte(body), 0o644)
	}
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func v870PreloadProject() *store.Project {
	return &store.Project{ID: "P-V870-PRE", Name: "预载", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z",
	}
}

// TestV870SkillPreload v8.7.0 R1：S4 按目标特征预载 ≤8 技能。
func TestV870SkillPreload(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.skills = v870SkillSource(t, t.TempDir())
	p := v870PreloadProject()
	_ = o.store.SaveProject(p)
	for _, a := range []*store.Asset{
		{ProjectID: p.ID, Value: "a.example.com", Detail: "指纹 Java Spring Cloud Gateway", ScopeStatus: "in_scope"},
		{ProjectID: p.ID, Value: "app.a.example.com", Detail: "Nginx login 登录面", ScopeStatus: "in_scope"},
	} {
		_, _ = o.store.AddAsset(a)
	}
	_, _ = o.store.UpsertFact(&store.FactRecord{ProjectID: p.ID, Key: "a.example.com.behavior", Value: "behavior_class=js-challenge-waf", Confidence: "confirmed", Note: "首触挑战页"})

	ids := o.preloadSkillIDs(p)
	if len(ids) == 0 || len(ids) > 8 {
		t.Fatalf("预载数应在 1..8: %v", ids)
	}
	joined := strings.Join(ids, ",")
	if !strings.Contains(joined, "java-deser-playbook") || !strings.Contains(joined, "spring-family") {
		t.Fatalf("Java 指纹应命中 java 族: %v", ids)
	}
	if !strings.Contains(joined, "identity-bootstrapping") || !strings.Contains(joined, "authz-diff") {
		t.Fatalf("登录面应命中身份族: %v", ids)
	}
	if !strings.Contains(joined, "evidence-standard") || !strings.Contains(joined, "capability-primitive-search") {
		t.Fatalf("全项目兜底技能应在场: %v", ids)
	}
	if strings.Contains(joined, "unrelated-skill") {
		t.Fatalf("无关技能不应入选: %v", ids)
	}
	block := o.skillPreloadBlock(p, ids)
	for _, id := range ids {
		if !strings.Contains(block, id) {
			t.Fatalf("预载块缺 %s", id)
		}
	}
	if !strings.Contains(block, "预载技能") {
		t.Fatalf("应有块标题: %s", block[:120])
	}
}


// TestV870SkillPreloadSpecA v8.7.0 R1：专项勾选 A → 预载 llm-top10（方法论随专项到位）。
func TestV870SkillPreloadSpecA(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.skills = v870SkillSource(t, t.TempDir())
	p := v870PreloadProject()
	p.Specializations = []string{"A"}
	_ = o.store.SaveProject(p)
	ids := o.preloadSkillIDs(p)
	found := false
	for _, id := range ids {
		if id == "llm-top10" {
			found = true
		}
	}
	if !found {
		t.Fatalf("专项 A 应预载 llm-top10: %v", ids)
	}
	// specW 不误载
	p2 := v870PreloadProject()
	p2.Specializations = []string{"W"}
	_ = o.store.SaveProject(p2)
	for _, id := range o.preloadSkillIDs(p2) {
		if id == "llm-top10" {
			t.Fatalf("专项 W 不应预载 llm-top10")
		}
	}
}

// TestV870SkillPreloadBudget v8.7.0 R1：预载正文预算帽——累计估算超 16K tok 时跳过后续
// 低优先技能，首个兜底技能恒保留；防止最坏组合（19.4K 实测）冲击 S4 上下文包。
func TestV870SkillPreloadBudget(t *testing.T) {
	dir := t.TempDir()
	big := "---\nid: big-x\ntitle: big\n---\n" + strings.Repeat("深度判据内容，逐项检查与阴阳对照要求。", 700)
	for _, id := range []string{"big-a", "big-b", "big-c", "big-d", "evidence-standard", "capability-primitive-search"} {
		body := strings.Replace(big, "big-x", id, 1)
		_ = os.WriteFile(filepath.Join(dir, id+".md"), []byte(body), 0o644)
	}
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := v48Orchestrator(t)
	o.skills = reg
	p := v870PreloadProject()
	_ = o.store.SaveProject(p)
	block := o.skillPreloadBlock(p, o.preloadSkillIDs(p))
	if estTokensForBlock(block) > 17000 {
		t.Fatalf("预载块应受 16K 预算帽约束（估算 %d）", estTokensForBlock(block))
	}
	if !strings.Contains(block, "evidence-standard") {
		t.Fatalf("首个兜底技能应恒保留")
	}
}
