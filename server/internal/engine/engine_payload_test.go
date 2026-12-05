package engine

// v10.0.1 P0-04（方案 §2.4 R04）引擎空 Payload 假成功修复回归测试：
//   W-A 缺少必要 Payload 的任务必须 BLOCKED（EMPTY_PAYLOAD），不得因治理门全 ALLOW
//       而返回 succeeded（原 gatewayExecuteSteps 空载假成功）。
//   W-B E3 动作执行必须继承任务上下文——ctx 取消后不得再执行（Kill 级联可达引擎）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v1001EngOrch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-ENG10", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

func emptyTask(o *Orchestrator, p *store.Project, stage string) *EngineTask {
	return &EngineTask{ID: "T-EMPTY-" + stage, ProjectID: p.ID, Stage: stage, Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID}, Payload: nil}
}

// TestWA_EmptyPayloadBlocked W-A：E1/E2/E4 空 Payload → BLOCKED（EMPTY_PAYLOAD）。
func TestWA_EmptyPayloadBlocked(t *testing.T) {
	o, _, p := v1001EngOrch(t)
	reg := o.engineRegistry()
	cases := []struct{ stage, name string }{
		{"s1", "asset"}, {"s3", "strategy"}, {"s6", "attackpath"},
	}
	for _, c := range cases {
		e := reg.ForStage(c.stage)
		if e == nil || e.Name() != c.name {
			t.Fatalf("阶段 %s 引擎路由异常", c.stage)
		}
		task := emptyTask(o, p, c.stage)
		plan, _ := e.Plan(task)
		res, err := e.Execute(task, plan)
		if err != nil {
			t.Fatalf("%s Execute 错误: %v", c.name, err)
		}
		if res.Status != "blocked" || !strings.Contains(res.ReasonCode, "EMPTY_PAYLOAD") {
			t.Fatalf("%s 空 Payload 必须 BLOCKED/EMPTY_PAYLOAD，实得 %s/%s（假成功未修复）",
				c.name, res.Status, res.ReasonCode)
		}
	}
}

// TestWB_E3RespectsTaskContext W-B：任务 ctx 取消后 E3 不再执行动作。
func TestWB_E3RespectsTaskContext(t *testing.T) {
	o, st, p := v1001EngOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	o.heads = v888Heads(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 预先取消（模拟 Kill 级联后调度残尾）
	task := &EngineTask{ID: "T-CTX", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Ctx: ctx,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "取消测试", Command: "echo should-not-run",
			PositiveObs: "should-not-run", CoverageEndpoint: "/x", VulnClass: "测试"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatalf("Execute 不应返回 error（以 blocked/failed 表达）: %v", err)
	}
	if res.Status == "succeeded" {
		t.Fatalf("W-B ctx 已取消不得 succeeded：%+v", res)
	}
	// 命令不得真实执行：证据链不应有 should-not-run 的执行输出
	evs, _ := st.ListEvidence(p.ID)
	for _, ev := range evs {
		if strings.Contains(ev.Output, "should-not-run") && strings.Contains(ev.Input, "取消测试") {
			t.Fatal("W-B ctx 取消后命令仍被执行")
		}
	}
}

// TestT12_E3EmptyPayloadBlocked T12（v10.0.2 P0-05）：E3 缺少 Action Payload 必须
// BLOCKED（EMPTY_PAYLOAD）——授权判断不得冒充执行结果。
func TestT12_E3EmptyPayloadBlocked(t *testing.T) {
	o, _, p := v1001EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	if e == nil || e.Name() != "verification" {
		t.Fatal("s4 应路由 verification 引擎")
	}
	task := emptyTask(o, p, "s4")
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatalf("E3 Execute 不应返回 error: %v", err)
	}
	if res.Status != "blocked" || !strings.Contains(res.ReasonCode, "EMPTY_PAYLOAD") {
		t.Fatalf("T12 E3 空 Payload 必须 BLOCKED/EMPTY_PAYLOAD，实得 %s/%s", res.Status, res.ReasonCode)
	}
}

// TestT13_E3RealExecutionChain T13（v10.0.2 P0-05）：E3 真实执行必须有 Permit 消费
// 与执行证据（exit/stderr 落证据）。
func TestT13_E3RealExecutionChain(t *testing.T) {
	o, st, p := v1001EngOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	o.heads = v888Heads(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-E3-REAL", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "回显验证", Command: "echo e3-chain-marker",
			PositiveObs: "e3-chain-marker", CoverageEndpoint: "/api/e3", VulnClass: "测试类"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatalf("Execute 不应返回 error: %v", err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("T13 真实执行应 succeeded: %s/%s", res.Status, res.ReasonCode)
	}
	// Permit 消费留痕：存在 consumed 状态的引擎 Permit
	perms, _ := st.ListPermits(p.ID)
	consumed := false
	for _, pm := range perms {
		if pm.Status == "consumed" && pm.ConsumedCount >= 1 {
			consumed = true
		}
	}
	if !consumed {
		t.Fatal("T13 E3 执行必须留下已消费的 Permit（统一 PEP）")
	}
	// 证据含真实执行输出
	evs, _ := st.ListEvidence(p.ID)
	found := false
	for _, ev := range evs {
		if strings.Contains(ev.Input, "e3-chain-marker") && strings.Contains(ev.Output, "e3-chain-marker") {
			found = true
		}
	}
	if !found {
		t.Fatal("T13 证据必须含真实执行输出")
	}
}

// sbxErrRunner 注入执行错误（P0-05 #8 结局区分验证）。
type sbxErrRunner struct{}

func (f *sbxErrRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	return &sbxErrHandle{}, nil
}
type sbxErrHandle struct{}

func (h *sbxErrHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	return "", "boom", -1, context.DeadlineExceeded
}
func (h *sbxErrHandle) Destroy(ctx context.Context) error { return nil }

// TestP005_ExecFailureDistinct T13b：执行基础设施失败必须 failed（不得混入 succeeded）。
func TestP005_ExecFailureDistinct(t *testing.T) {
	o, st, p := v1001EngOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	o.heads = v888Heads(t)
	o.sandbox = &sbxErrRunner{}
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-EXECFAIL", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "失败区分", Command: "echo x", PositiveObs: "x"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatalf("Execute 不应返回 error: %v", err)
	}
	if res.Status != "failed" || !strings.Contains(res.ReasonCode, "EXEC_FAILED") {
		t.Fatalf("P0-05#8 执行失败必须 failed/EXEC_FAILED，实得 %s/%s", res.Status, res.ReasonCode)
	}
	// 全结局审计：EXEC_FAILED 审计事件带 correlation
	audits, _ := o.DomainRepo().ListAuditEvents(p.ID)
	found := false
	for _, a := range audits {
		if a.ReasonCode == "EXEC_FAILED" && a.CorrelationID != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("P0-02#12 执行失败必须写带 CorrelationID 的审计事件")
	}
}
