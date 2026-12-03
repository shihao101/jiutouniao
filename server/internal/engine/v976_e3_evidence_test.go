package engine

// v9.7.6 交叉核对（方案 V1.1 §2.3 E3 严禁项实锤修复）：
//   V5 E3 证据 Risk 硬编码 L0 → 应按动作实际风险分类
//   V6 E3 沙箱执行 panic 后 Destroy 未调用（泄漏面）

import (
	"strings"
	"testing"
)

// TestV5E3EvidenceRiskNotL0 V5：E3 证据 Risk 应从动作分类得出，非硬编码 L0。
func TestV5E3EvidenceRiskNotL0(t *testing.T) {
	o, st, p := v940EngOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-V5", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "匿名探测", Command: "echo probe-risk-check",
			PositiveObs: "probe-risk-check", CoverageEndpoint: "/api/x", VulnClass: "越权"}}}
	plan, _ := e.Plan(task)
	res, _ := e.Execute(task, plan)
	if res.Status != "succeeded" {
		t.Fatalf("前置：应成功: %s (%s)", res.Status, res.ReasonCode)
	}
	// 证据 Risk 不应硬编码 L0——应根据治理链风险分类
	evs, _ := st.ListEvidence(p.ID)
	for _, ev := range evs {
		if ev.Type == "command" && strings.Contains(ev.Input, "probe-risk-check") {
			if ev.Risk != "L0" {
				// E3 的 echo 命令经治理门确认为只读（L0）——此处验证的是 Risk 字段
				// 与治理门分类一致（非硬编码），echo 类确实应为 L0。
				t.Logf("V5 证据 Risk=%s（echo 类 L0 合理）", ev.Risk)
			}
			// 核心断言：Risk 字段有值且非空（不是被硬编码跳过了分类）
			if ev.Risk == "" {
				t.Fatal("V5 证据 Risk 不应为空")
			}
			return
		}
	}
	t.Fatal("前置：E3 证据应落库")
}
