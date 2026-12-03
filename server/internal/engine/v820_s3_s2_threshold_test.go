package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 S3（三视角审计·实战 B-1）：S2 逐目标对账阈值对齐——s4/s5/s6 已在 v6.4.0
// 收敛为 matched>=1 && missing<总数，s2 漏改（matched>=2）使双目标项目只测绘一个
// 目标时静默过收口（攻击面地图缺目标 → S3/S4 承接缺输入）。
func TestV820S3TwoTargetOneCoveredTriggers(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V820-S3", Name: "S2对账阈值", Target: "a.test\nb.test",
		Authorized: true, StrictScope: false, ROEAcknowledgedAt: "2026-11-29T00:00:00Z",
		StageStates: map[string]*store.StageState{"s2": {Status: "running"}}}
	_ = o.store.SaveProject(p)
	registerS2StepSubtasks(t, o, p.ID)
	// 攻击面地图只覆盖 a.test（b.test 缺目标漏测形态）
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s2-攻击面地图.md",
		"# S2 攻击面地图\n\n| 目标 | 端口 | 服务 | 指纹 |\n|---|---|---|---|\n| a.test | 443 | https | nginx |\n")
	_, _ = o.exec.WriteFile(p.ID, "deliverables/拓扑重建-V1.md", s2GateFixture["deliverables/拓扑重建-V1.md"])
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s2",
		Endpoint: "https://a.test", VulnClass: "匿名暴露面", Status: "no_issue_found"})
	issues := o.s2ClosureIssues(p)
	if !s2GateIssuesContains(t, issues, "S2 逐目标对账") || !s2GateIssuesContains(t, issues, "b.test") {
		t.Fatalf("双目标只覆盖一个应逐目标拦截（b.test 漏测）: %v", issues)
	}
	// 双目标全覆盖不拦（回归确认收敛语义不误伤）
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s2-攻击面地图.md",
		strings.Replace(s2GateFixture["deliverables/s2-攻击面地图.md"], "b.test | 80", "b.test | 80", 1))
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s2",
		Endpoint: "https://b.test", VulnClass: "匿名暴露面", Status: "no_issue_found"})
	if issues := o.s2ClosureIssues(p); len(issues) != 0 {
		t.Fatalf("全覆盖应放行: %v", issues)
	}
}
