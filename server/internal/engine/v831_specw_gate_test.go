package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.1 核对轮（后端审计发现）：specW 收口门接线——isSpecStage 单一事实源缺 specW
// 导致 complete_stage 契约门/V3 采集/反思门名单/fixplan 对账全部跳过 specW（死代码）。
func TestV831SpecWIsSpecStage(t *testing.T) {
	if !isSpecStage("specW") {
		t.Fatal("isSpecStage 必须纳入 specW（单一事实源——五处调用点依赖）")
	}
}

// 契约门经 complete_stage 真实路径生效（前轮测试只直调 specClosureIssues，未走门路径——盲点）。
func TestV831SpecWContractGateViaCompleteStage(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-SWG", Target: "git@example:app.git", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z", Specializations: []string{"W"},
		StageStates: map[string]*store.StageState{"specW": {Status: "running"}}}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "源码", Value: "git@example:app.git"})
	// 无前置契约登记 → complete_stage 被确定性门拦截（文案点名缺失契约件）
	got := o.dispatch(testCtx(), p, "specW", mkCall("complete_stage", `{"summary":"完成"}`))
	if !strings.Contains(got, "源码获取") && !strings.Contains(got, "依赖仓库") && !strings.Contains(got, "映射关系") {
		t.Fatalf("complete_stage 应被 specW 契约门拦截并点名缺失件: %s", got)
	}
	// V3 采集：specW 阶段的 summary 双通道清单落 StageState
	got2 := o.dispatch(testCtx(), p, "specW", mkCall("complete_stage",
		`{"summary":"完成\n[就绪未执行] W4 sink-A 待黑盒验证\n[l2_approved_unused] W10 PoC-1 未使用","ready_but_unexecuted":["W4 sink-A 待黑盒验证"],"l2_approved_unused":["W10 PoC-1 未使用"]}`))
	_ = got2
	v3 := p.StageStates["specW"].V3Ready
	if len(v3) == 0 || !strings.Contains(strings.Join(v3, ";"), "W4 sink-A") {
		t.Fatalf("specW V3Ready 应被采集（S5/S6/S7 移交块消费），实际 %v", v3)
	}
}
