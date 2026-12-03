package engine

// v8.6.0 S4/P2-15/P3-17/P3-18 报告与日志测试——单目标阶梯卡点、工具产出密度、决策复盘章。

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TestV860LadderStallLine P2-15：梯级卡点分析——depth<2 的 needs_follow_up 计入卡点行。
func TestV860LadderStallLine(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-ST", Name: "卡点", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/x", VulnClass: "信息泄露", Status: "needs_follow_up",
		Depth: "D1", Notes: "待补差分", ObservedResult: "undetermined_timeout"})
	blk := o.ladderStatsBlock(p)
	if !strings.Contains(blk, "梯级卡点") {
		t.Fatalf("有 depth<2 待续条目应输出卡点行: %s", blk)
	}
	if !strings.Contains(blk, "缺差分对照") {
		t.Fatalf("卡点行应说明缺什么: %s", blk)
	}
}

// TestV860ToolLogAndDensity P3-16/17：工具选择日志落 tools.jsonl，S8 草稿含产出密度。
func TestV860ToolLogAndDensity(t *testing.T) {
	ap, st := testApprover(t)
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	cfg.DataDir = dir
	o := &Orchestrator{store: st, exec: newTestExec(t, dir), bus: events.NewBus(), cfg: cfg,
		llm: llm.NewMock(), tokens: map[string]int64{}, approver: ap}
	p := &store.Project{ID: "P-V860-TL", Name: "工具日志", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "run_command",
		Arguments: `{"command":"echo hi","reason":"探针连通性验证"}`})
	_ = r
	raw, err := o.exec.ReadFile(p.ID, "tools.jsonl")
	if err != nil || !strings.Contains(raw, "run_command") || !strings.Contains(raw, "探针连通性验证") {
		t.Fatalf("tools.jsonl 应记录工具与理由: %v %.200s", err, raw)
	}
	_, _ = o.exec.WriteFile(p.ID, "evidence/s4-probe.txt", "result")
	o.s8EngineDrafts(p)
	draft, _ := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if !strings.Contains(draft, "工具产出密度") {
		t.Fatalf("S8 草稿应含工具产出密度: %.200s", draft)
	}
}

// TestV860DecisionRetrospect P3-18：S8 草稿决策复盘章——读 decisions.json 统计决策分布。
func TestV860DecisionRetrospect(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-DR", Name: "决策复盘", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	for _, args := range []map[string]any{
		{"endpoint": "https://a.com/u1", "vuln_class": "业务逻辑", "status": "needs_follow_up", "notes": "x", "observed_result": "not_tested"},
		{"endpoint": "https://a.com/u2", "vuln_class": "业务逻辑", "status": "vulnerable", "notes": "确证 evidence/s5-a.txt"},
	} {
		o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	}
	o.s8EngineDrafts(p)
	draft, _ := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if !strings.Contains(draft, "决策复盘") {
		t.Fatalf("S8 草稿应含决策复盘章: %.300s", draft)
	}
	if !strings.Contains(draft, "BFS_RECON") || !strings.Contains(draft, "DFS_DEEPEN") {
		t.Fatalf("决策复盘应含决策分布: %.300s", draft)
	}
	_ = fmt.Sprintf
}
