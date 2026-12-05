package engine

// v9.4.0 P0-01 引擎执行切片回归测试（方案 V1.0 §3.5 验收测试）：
//   ENG-06 Gateway DENY → 引擎不得报告成功（Status=denied + reason）；
//   ENG-07 Gateway nil → fail-closed（v9.1 已有，回归守卫）；
//   ENG-08 Validate 内容级校验——伪造 EV 引用失败，真实引用通过。
// 本切片 = Gateway 真实消费 PEP（governanceGates+审批全链）+ 产物引用存在性校验；
// E1-E5 全量业务执行（ENG-01..05）属 R4 全量工作包，本轮未完成并如实标注。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v940EngOrch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.approver = NewApprover(st, o.bus, "all") // PEP 审批链装配（all 策略聚焦治理门行为）
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V940-ENG", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused", StrictScope: true,
		Scope: "https://t.example.com"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestENG06GatewayDenyNotSuccess ENG-06：范围外动作经统一 PEP 得 DENY → 引擎结果 denied。
// v10.0.2（P0-05）：DENY 语义在真实 Action Payload 上验证（空载直接 BLOCKED EMPTY_PAYLOAD）。
func TestENG06GatewayDenyNotSuccess(t *testing.T) {
	o, _, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-ENG6", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "越界探测", Command: "curl -s https://out-of-scope.example.net/admin",
			CoverageEndpoint: "/admin", VulnClass: "越权"}}}
	plan := &ExecutionPlan{Engine: e.Name(), Stage: "s4",
		Steps: []string{"curl -s https://out-of-scope.example.net/admin"}}
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "denied" {
		t.Fatalf("ENG-06 PEP DENY 后引擎不得报告成功，实得 Status=%s（reason=%s）", res.Status, res.ReasonCode)
	}
	if strings.TrimSpace(res.ReasonCode) == "" {
		t.Fatal("denied 必须携带 reason_code")
	}
}

// TestENG06GatewayAllowSucceeds Gateway 全 ALLOW → Status=succeeded（真实 PEP 消费）。
func TestENG06GatewayAllowSucceeds(t *testing.T) {
	o, _, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-ENG6B", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "被动核查", Command: "echo passive-recon-check",
			PositiveObs: "passive-recon-check", CoverageEndpoint: "/check", VulnClass: "信息泄露"}}}
	plan := &ExecutionPlan{Engine: e.Name(), Stage: "s4",
		Steps: []string{"echo passive-recon-check"}}
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("ALLOW 路径应 succeeded（统一治理链真实执行），实得 %s（%s）", res.Status, res.ReasonCode)
	}
	// v10.0.2（P0-02）：治理消费以 Permit 留痕（工单绑定 + 消费状态）
	perms, _ := o.store.ListPermits(p.ID)
	bound := false
	for _, pm := range perms {
		if pm.Status == "consumed" && pm.ApprovalID != "" {
			bound = true
		}
	}
	if !bound {
		t.Fatal("ALLOW 路径必须留 Permit 消费留痕（审批绑定）")
	}
}

// TestENG08ValidateEvidenceRefs ENG-08：伪造 EV 引用 Validate 失败；真实引用通过。
func TestENG08ValidateEvidenceRefs(t *testing.T) {
	o, st, p := v940EngOrch(t)
	evID, err := st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s4",
		Type: "command", Input: "curl", Output: "200 OK"})
	if err != nil {
		t.Fatal(err)
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-ENG8", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID}}
	// 真实引用 → OK
	vr, _ := e.Validate(task, &EngineResult{TaskID: "T-ENG8", Engine: e.Name(),
		Status: "succeeded", EvidenceRefs: []string{evID}})
	if vr == nil || !vr.OK {
		t.Fatalf("真实 EV 引用应通过: %+v", vr)
	}
	// 伪造引用 → 失败（阶段不得标记完成）
	vr, _ = e.Validate(task, &EngineResult{TaskID: "T-ENG8", Engine: e.Name(),
		Status: "succeeded", EvidenceRefs: []string{"EV-FAKE999"}})
	if vr == nil || vr.OK {
		t.Fatalf("ENG-08 伪造 EV 引用 Validate 必须失败: %+v", vr)
	}
	// 非法 Status → 失败
	vr, _ = e.Validate(task, &EngineResult{TaskID: "T-ENG8", Engine: e.Name(),
		Status: "everything-fine", EvidenceRefs: nil})
	if vr == nil || vr.OK {
		t.Fatalf("非法 Status 必须失败: %+v", vr)
	}
}
