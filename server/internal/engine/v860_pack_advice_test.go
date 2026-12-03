package engine

// v8.6.0 G1/P0-3 上下文包决策建议块测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G1。
// 覆盖矩阵块内注入「决策建议（TDI）」：开放态分支按 TDI 升序列出（DFS 候选在前），
// 每行含分值与建议动作；回退开关 tdi_v860=false 时整块省略。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func TestV860ContextPackDecisionAdvice(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-ADV", Name: "决策建议", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// 低 TDI（DFS 候选）与高 TDI（BFS/剪枝候选）各一
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/up", VulnClass: "文件上传", Status: "vulnerable",
		Depth: "D3", Notes: "确证 evidence/s4-up.txt", Count: 2})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/adm", VulnClass: "未授权访问", Status: "needs_follow_up",
		ObservedResult: "channel_blocked", Notes: "000", Count: 5})

	pack := o.buildContextPack(p, "s4")
	if !strings.Contains(pack, "决策建议（TDI") {
		t.Fatalf("上下文包应含决策建议块: %.200s", pack)
	}
	if !strings.Contains(pack, "DFS_DEEPEN") || !strings.Contains(pack, "BFS_RECON") {
		t.Fatalf("决策建议应含 DFS 与 BFS 建议: %.400s", pack)
	}
	if !strings.Contains(pack, "TDI=") {
		t.Fatalf("建议行应含 TDI 分值")
	}
	// 回退开关关闭 → 整块省略
	f := false
	o.cfg.Guard.TdiV860 = &f
	pack2 := o.buildContextPack(p, "s4")
	if strings.Contains(pack2, "决策建议（TDI") {
		t.Fatalf("开关关闭应省略决策建议块")
	}
	_ = store.CategoryForVulnClass
}
