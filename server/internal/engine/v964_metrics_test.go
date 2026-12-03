package engine

// v9.6.4 终审交叉核对（方案 V1.0 §2.3 单一报告数据源）：
// E5 Metrics 必须与 keyFigures 同源（报告数字/对账门/上下文块/E5 快照四处一套统计）——
// 修复前 engineMetrics 独立实现，口径漂移（tokens_total 等维度双实现缺失）。

import (
	"testing"

	"jiutouniao/internal/store"
)

func TestE5MetricsSameSourceAsKeyFigures(t *testing.T) {
	o, st, p := v940EngOrch(t)
	poc := []store.FindingPOC{{Request: "GET /", Response: "200"}}
	_, _ = st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "A 确证",
		Severity: "高", Detail: "d", Confidence: "确证", POC: poc})
	_, _ = st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "B 疑似",
		Severity: "中", Detail: "d", Confidence: "疑似"})
	_, _ = st.AddUsage(p.ID, "s4", 2500, 500)
	kf := o.keyFigures(p.ID)
	m := o.engineMetrics(p.ID)
	if m.FindingsTotal != kf["findings"].(int) {
		t.Fatalf("findings 双口径漂移: metrics=%d kf=%v", m.FindingsTotal, kf["findings"])
	}
	if m.FindingsConfirmed != kf["findings_confirmed"].(int) {
		t.Fatalf("confirmed 双口径漂移: metrics=%d kf=%v", m.FindingsConfirmed, kf["findings_confirmed"])
	}
	if m.FindingsSuspect != kf["findings_suspect"].(int) {
		t.Fatalf("suspect 双口径漂移: metrics=%d kf=%v", m.FindingsSuspect, kf["findings_suspect"])
	}
	if m.CoverageUnits != kf["coverage_units"].(int) {
		t.Fatalf("coverage 双口径漂移: metrics=%d kf=%v", m.CoverageUnits, kf["coverage_units"])
	}
}
