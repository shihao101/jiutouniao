package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.3 Bug①（用户实报某项目）：预算耗尽阶段在「启动恢复态 paused」下重跑
// 立即失败——grantResumeBudget 只认 failed，paused 态零授予，操作者必须连点两次重跑。
func TestV833GrantOnPausedBudgetExhausted(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.cfg.Engine.ResumeGrantPct = 25
	p := &store.Project{ID: "P-GR", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z", Status: "paused", BudgetTokens: 0, // 0→回退 MaxProjectTokens
		StageStates: map[string]*store.StageState{"s4": {Status: "paused",
			PauseReason: "token/迭代预算耗尽（可提升 max_stage_iterations 或项目 budget_tokens 后重跑续接）",
			Summary:     "token 预算耗尽（max_project_tokens）"}}}
	_ = st.SaveProject(p)

	o.grantResumeBudget(p)
	grants := p.BudgetGrants
	if grants <= 0 {
		t.Fatalf("paused+预算耗尽 重跑应授予增量预算（BudgetGrants>0），实际 %d", grants)
	}
	// 授予必须时间线留痕（红队：预算追加可审计）
	tl, _ := st.ListTimeline(p.ID)
	found := false
	for _, e := range tl {
		if strings.Contains(e.Event, "续跑预算授予") || strings.Contains(e.Detail, "续跑预算授予") {
			found = true
		}
	}
	if !found {
		t.Fatal("授予必须时间线留痕")
	}
}
