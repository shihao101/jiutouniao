package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.0 specW（Web 源码白盒专项）：插入门/适用面/前置契约门/反思门/贯穿——与 specB2 同构。
func TestV830SpecWInsertionAndOrder(t *testing.T) {
	heads, err := LoadHeads("../../../heads")
	if err != nil {
		t.Fatal(err)
	}
	pl := Pipeline(heads, []string{"W"})
	if len(pl) != 9 {
		t.Fatalf("仅勾选 W 的流水线应为 9 阶段，实际 %v", pl)
	}
	if pl[4] != "specW" {
		t.Fatalf("specW 应插在 s4 与 s5 之间（下标 4），实际 %v", pl)
	}
	if w := heads["specW"]; w == nil || !strings.Contains(w.Body, "W4 危险 sink 定位") {
		t.Fatal("specW 头应加载且含 W4 双链路条目")
	}
}

func TestV830SpecWApplicabilityAndContract(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-SW", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z", Specializations: []string{"W"},
		StageStates: map[string]*store.StageState{"specW": {Status: "running"}}}
	_ = st.SaveProject(p)
	// 适用面：源码类资产 → 适用（契约门生效）
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "源码", Value: "git@example:app.git"})
	if !o.specHasApplicableAssets(p, "specW") {
		t.Fatal("源码类资产应判定 specW 适用")
	}
	// 无源码资产 → 豁免
	p2 := &store.Project{ID: "P-SW2", Target: "https://t.example.edu.cn/", StageStates: map[string]*store.StageState{"specW": {Status: "running"}}}
	_ = st.SaveProject(p2)
	if o.specHasApplicableAssets(p2, "specW") {
		t.Fatal("无源码类资产应豁免")
	}
	// 前置契约缺失 → 收口拦截（文案含缺失项）
	if issues := o.specClosureIssues(p, "specW"); len(issues) == 0 {
		t.Fatal("前置契约缺失应拦截 specW 收口")
	} else {
		found := false
		for _, it := range issues {
			if strings.Contains(it, "源码获取") || strings.Contains(it, "依赖仓库") || strings.Contains(it, "映射关系") {
				found = true
			}
		}
		if !found {
			t.Fatalf("拦截文案应点名缺失契约件: %v", issues)
		}
	}
}

func TestV830SpecWNotEnabledNeverActive(t *testing.T) {
	// 未勾选 W 的项目流水线不含 specW（skipped 语义）
	heads, err := LoadHeads("../../../heads")
	if err != nil {
		t.Fatal(err)
	}
	for _, pl := range []struct{ spec string }{} {
		_ = pl
	}
	pl := Pipeline(heads, nil)
	for _, sid := range pl {
		if sid == "specW" {
			t.Fatal("未勾选时 specW 不得入流水线")
		}
	}
}
