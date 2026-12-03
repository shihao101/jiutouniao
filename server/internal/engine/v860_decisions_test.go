package engine

// v8.6.0 G3/P0-4 决策账本测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G3。
// update_coverage 落账后引擎写入 decisions.json（追加式，模型只读）：时间/阶段/分支键/
// TDI 分值/决策/依据；回退开关 tdi_v860=false 时不写。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

func TestV860DecisionsLedger(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-DEC", Name: "决策账本", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	args := map[string]any{"endpoint": "https://a.com/api/u", "vuln_class": "业务逻辑",
		"status": "needs_follow_up", "notes": "待续", "observed_result": "not_tested"}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "覆盖矩阵已更新") {
		t.Fatalf("update_coverage 应放行: %s", r)
	}
	raw, err := o.exec.ReadFile(p.ID, "decisions.json")
	if err != nil {
		t.Fatalf("decisions.json 应存在: %v", err)
	}
	for _, want := range []string{"\"TDI\"", "decision", "branch", "stage"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("账本应含 %s: %.300s", want, raw)
		}
	}
	// 第二次落账追加（不是覆盖）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s5",
		Endpoint: "https://a.com/api/x", VulnClass: "业务逻辑", Status: "vulnerable", Notes: "确证"})
	o.recordDecision(p, "s5", &store.CoverageEntry{ProjectID: p.ID, Stage: "s5",
		Endpoint: "https://a.com/api/x", VulnClass: "业务逻辑", Status: "vulnerable", Notes: "确证", Count: 1})
	raw2, _ := o.exec.ReadFile(p.ID, "decisions.json")
	if strings.Count(raw2, "\"branch\"") < 2 {
		t.Fatalf("两次决策应追加两行: %.300s", raw2)
	}
}
