package engine

// v10.0.2 P1-03（修复指令测试矩阵 T19）：ActionID/CorrelationID 全链路一致——
// ActionRequest → Permit → Evidence 同一关联标识（不得各环节重新生成）。

import (
	"strings"
	"testing"
)

func TestT19_CorrelationChainE3(t *testing.T) {
	o, st, p := v1001EngOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	o.heads = v888Heads(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-T19", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "关联链验证", Command: "echo t19-correlation",
			PositiveObs: "t19-correlation", CoverageEndpoint: "/t19", VulnClass: "测试"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("T19 执行应成功: %v %s/%s", err, res.Status, res.ReasonCode)
	}
	// Permit 与证据的 CorrelationID 必须一致且非空
	perms, _ := st.ListPermits(p.ID)
	var corr string
	for _, pm := range perms {
		if pm.Status == "consumed" && pm.CorrelationID != "" {
			corr = pm.CorrelationID
		}
	}
	if corr == "" {
		t.Fatal("T19 Permit 必须携带非空 CorrelationID")
	}
	evs, _ := st.ListEvidence(p.ID)
	matched := false
	for _, ev := range evs {
		if strings.Contains(ev.Input, "t19-correlation") && ev.CorrelationID == corr {
			matched = true
		}
	}
	if !matched {
		t.Fatalf("T19 证据必须携带与 Permit 相同的 CorrelationID %s", corr)
	}
}
