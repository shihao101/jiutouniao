package engine

// v8.6.0 G1/P0-2/P0-5 rerankSubtasks TDI 加权测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G1。
// 语义：TDI 的倒数加权（易闭合分支优先摘取）+ PriorityWhy 注入决策建议（BFS/DFS/DECIDE/PRUNE）；
// 回退开关 tdi_v860=false 时回到纯覆盖状态打分（PriorityWhy 无 TDI 字样）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

func v860RerankFixture(t *testing.T, o *Orchestrator) *store.Project {
	t.Helper()
	p := &store.Project{ID: "P-V860-RR", Name: "rerank TDI", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// 低 TDI：确证漏洞带深度与证据
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/api/upload", VulnClass: "文件上传", Status: "vulnerable",
		Depth: "D3", Notes: "差分确证 evidence/s4-up.txt", Count: 2})
	// 高 TDI：通道阻塞待续多轮
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/admin", VulnClass: "未授权访问", Status: "needs_follow_up",
		ObservedResult: "channel_blocked", Notes: "000 超时", Count: 5})
	// 两个子任务分别匹配两条覆盖
	for _, st := range []struct{ id, title string }{
		{"ST-A", "完成 https://a.com/api/upload 文件上传利用链闭环"},
		{"ST-B", "推进 https://a.com/admin 未授权访问换通道复测"},
	} {
		_ = o.store.SaveSubtask(&store.Subtask{ProjectID: p.ID, Stage: "s4", ID: st.id, Title: st.title, Status: "pending"})
	}
	return p
}

// TestV860RerankTDIWeighted 低 TDI 分支优先且建议注入 PriorityWhy。
func TestV860RerankTDIWeighted(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v860RerankFixture(t, o)
	ranked := o.rerankSubtasks(p, "s4")
	if len(ranked) != 2 {
		t.Fatalf("应重排 2 个子任务: %d", len(ranked))
	}
	if ranked[0].ID != "ST-A" {
		t.Fatalf("低 TDI（易闭合）分支应排第一: %+v", ranked)
	}
	if !strings.Contains(ranked[0].PriorityWhy, "TDI") {
		t.Fatalf("PriorityWhy 应含 TDI 建议: %q", ranked[0].PriorityWhy)
	}
	if !strings.Contains(ranked[0].PriorityWhy, "TDI=") {
		t.Fatalf("PriorityWhy 应含 TDI 分值: %q", ranked[0].PriorityWhy)
	}
}

// TestV860RerankTDIRollback 回退开关关闭时无 TDI 注入。
func TestV860RerankTDIRollback(t *testing.T) {
	o, _ := v48Orchestrator(t)
	f := false
	o.cfg.Guard.TdiV860 = &f
	p := v860RerankFixture(t, o)
	ranked := o.rerankSubtasks(p, "s4")
	for _, st := range ranked {
		if strings.Contains(st.PriorityWhy, "TDI") {
			t.Fatalf("开关关闭不应注入 TDI: %q", st.PriorityWhy)
		}
	}
}

var _ = llm.ToolCall{}
var _ = context.Background()
var _ = strings.Contains
