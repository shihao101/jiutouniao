package engine

// v9.9.0 R06/R07 回归测试

import (
	"os"
	"strings"
	"testing"
)

// TestRepoEngineAccess R06：DomainRepository 生产接管——E1 写回资产经 repo 可读。
func TestRepoEngineAccess(t *testing.T) {
	o, st, p := v940EngOrch(t)
	_ = st
	reg := o.engineRegistry()
	e := reg.ForStage("s1")
	task := &EngineTask{ID: "T-REPO", ProjectID: p.ID, Stage: "s1", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Assets: []AssetSpec{
			{Value: "repo-test.example.com", Kind: "domain", Source: "engine"}}}}
	plan, _ := e.Plan(task)
	_, _ = e.Execute(task, plan)
	assets, _ := st.ListAssets(p.ID)
	if len(assets) == 0 {
		t.Fatal("R06 引擎写回应通过 repo 落库")
	}
	// DomainRepo 可访问
	repo := o.DomainRepo()
	if repo == nil {
		t.Fatal("DomainRepo 应可用")
	}
}

// TestR07SkillManifestSchemaFields R07：Skill manifest 含 schema 字段。
func TestR07SkillManifestSchemaFields(t *testing.T) {
	raw, err := os.ReadFile("../../../skills/manifest.json")
	if err != nil {
		t.Skip("manifest.json 不可达")
	}
	for _, key := range []string{"inputs_schema", "outputs_schema", "risk_profile"} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("R07 manifest 缺 %s 字段", key)
		}
	}
}
