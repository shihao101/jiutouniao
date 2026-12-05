package engine

import (
	"context"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.3 Bug① 完整路径验证：RunStage（POST stage/s4/run 的真实入口）在 paused+预算耗尽
// 状态下重跑 → grantResumeBudget 授予 → budget_grants > 0 持久化。
func TestV833RunStageGrantsOnPaused(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.cfg.Engine.ResumeGrantPct = 25
	p := &store.Project{ID: "P-RS", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z", Status: "paused",
		StageStates: map[string]*store.StageState{"s4": {Status: "paused",
			Summary: "token 预算耗尽（max_project_tokens）"}}}
	_ = st.SaveProject(p)

	heads, herr := LoadHeads("../../../heads")
	if herr != nil {
		t.Fatal(herr)
	}
	o.heads = heads // RunStage 经 runPipeline 需要 heads 注册表
	if o.liveP == nil {
		o.liveP = map[string]*store.Project{}
	}
	if o.projModel == nil {
		o.projModel = map[string]string{}
	}
	if o.running == nil {
		o.running = map[string]context.CancelFunc{}
	}
	if o.loops == nil {
		o.loops = map[string][]string{}
	}
	if o.loopTotal == nil {
		o.loopTotal = map[string]int{}
	}
	// v10.1.2 夹具补初始化：流水线协程内 consumeInput/批量预算会写这些 map——生产
	// NewOrchestrator 全量初始化，测试装配需对齐，否则 goroutine panic（可恢复但污染日志、
	// 且与断言竞态会让本测试间歇失败）。
	if o.inputs == nil {
		o.inputs = map[string][]string{}
	}
	if o.batchStats == nil {
		o.batchStats = map[string]*batchBudgetState{}
	}
	if o.inhLogged == nil {
		o.inhLogged = map[string]bool{}
	}
	// 调试：grantResumeBudget 直调同 fixture 应授予（TestV833GrantOnPaused 已证）
	o.grantResumeBudget(p)
	t.Logf("直调后 BudgetGrants=%d status=%s", p.BudgetGrants, p.Status)
	if err := o.RunStage("P-RS", "s4"); err != nil {
		t.Fatalf("RunStage 应成功启动: %v", err)
	}
	got, _ := st.GetProject("P-RS")
	t.Logf("GetProject 后 BudgetGrants=%d", got.BudgetGrants)
	o.liveMu.Lock()
	lp := o.liveP["P-RS"]
	o.liveMu.Unlock()
	if lp != nil {
		t.Logf("liveP BudgetGrants=%d status=%s", lp.BudgetGrants, lp.Status)
	} else {
		t.Logf("liveP 无 P-RS 注册")
	}
	if got.BudgetGrants <= 0 {
		t.Fatalf("RunStage 后 BudgetGrants 应 >0（paused 授予），实际 %d", got.BudgetGrants)
	}
}
