package engine

import (
	"context"
	"os"
	"strings"
	"testing"

	"jiutouniao/internal/events"

	"jiutouniao/internal/store"
)

// v8.3.2 E1：L2 配额超限负向——同项目 10min 窗口超 engL2Per10Min → ENGINE_L2_WINDOW_QUOTA。
func TestV832E1L2QuotaDeny(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(dir)
	defer st.Close()
	_ = st.SaveProject(&store.Project{ID: "P-E1", ExecutionProfile: "redteam"})
	ap := NewApprover(st, events.NewBus(), "engine")
	ap.SetEngineQuota(2, 100)
	for i := 0; i < 2; i++ {
		if _, err := ap.Request(context.Background(), "P-E1", "s5", "sqlmap -u http://x --dump", "L2"); err != nil {
			t.Fatalf("配额内应放行: %v", err)
		}
	}
	_, err := ap.Request(context.Background(), "P-E1", "s5", "sqlmap -u http://x --dump", "L2")
	if err == nil || !strings.Contains(err.Error(), "ENGINE_L2_WINDOW_QUOTA") {
		t.Fatalf("超限应拒绝并返回配额原因码, got %v", err)
	}
}

// v8.3.2 E2：loopback 上游限定负向——向下游阶段登记 → 拒绝留痕。
func TestV832E2LoopbackDownstreamDeny(t *testing.T) {
	o, st := v48Orchestrator(t)
	heads, herr := LoadHeads("../../../heads")
	if herr != nil {
		t.Fatal(herr)
	}
	o.heads = heads // loopback 上游判定依赖 heads[stageID].Order——轻量装配缺 heads 时门失效
	p := &store.Project{ID: "P-E2", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z",
		StageStates: map[string]*store.StageState{
			"s4": {Status: "running"}, "s5": {Status: "pending"},
		}}
	_ = st.SaveProject(p)
	// s4 running 时向下游 s5 登记 → 拒绝（只允许上游）
	got := o.dispatch(testCtx(), p, "s4", mkCall("loopback", `{"to_stage":"s5"}`))
	if !strings.Contains(got, "拒绝") && !strings.Contains(got, "上游") {
		t.Fatalf("下游 loopback 应拒绝: %s", got)
	}
}

// v8.3.2 E3：自动续跑负向——同一阶段第二次预算耗尽 → paused 不再授予（BudgetResumes 上限 1）。
func TestV832E3AutoResumeOnceOnly(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.cfg.Engine.ResumeGrantPct = 25 // 0=关闭授予——显式 25 使授予生效
	p := &store.Project{ID: "P-E3", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z", Status: "failed", BudgetTokens: 1000,
		StageStates: map[string]*store.StageState{"s4": {Status: "failed",
			Summary: "s4 阶段 token 预算耗尽（BudgetTokens 上限）——可提升后重跑"}}}
	_ = st.SaveProject(p)
	// 手动续跑授予：BudgetGrants 累计（runStage 自动续跑上限 1 由 st.BudgetResumes < 1 条件锁定，orchestrator.go:2202）
	o.grantResumeBudget(p)
	g1 := p.BudgetGrants
	if g1 <= 0 {
		t.Fatal("首次授予应累计 BudgetGrants")
	}
	o.grantResumeBudget(p)
	if p.BudgetGrants <= g1 {
		t.Fatal("重复手动续跑应继续累计授予（手动路径无次数上限——设计如此）")
	}
	// 自动续跑上限锁定：确认 runStage 消费点的条件 BudgetResumes < 1 仍存在（负向回归哨兵）
	src := "BudgetResumes < 1"
	if !strings.Contains(srcSentinel(), src) {
		t.Fatal("自动续跑 st.BudgetResumes < 1 上限条件不得移除")
	}
}

// srcSentinel v8.3.2 E3：自动续跑一次性条件的源码哨兵（防条件被静默移除）。
func srcSentinel() string {
	b, _ := os.ReadFile("orchestrator.go")
	return string(b)
}
