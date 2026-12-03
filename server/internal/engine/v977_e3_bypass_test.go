package engine

// v9.7.7 终审交叉核对（方案 V1.1 §2.3 E3 严禁项「先检查授权，随后绕过 Gateway 直接
// 调用执行器」实锤修复）：
//   B-E3 E3 实际命令执行前必须经治理门（governanceGates 全链）——修复前治理门只查
//      计划描述文本，实际 exec.Run 命令未经授权直接执行（治理旁路）。

import (
	"strings"
	"testing"
)

// TestE3CommandGovernanceChecked E3 实际命令经治理门后才执行。
func TestE3CommandGovernanceChecked(t *testing.T) {
	o, st, p := v940EngOrch(t)
	p.StrictScope = true
	p.Scope = "https://t.example.com"
	_ = st.SaveProject(p)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	// 范围外命令——治理门应拦截
	task := &EngineTask{ID: "T-E3B", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "范围外探测", Command: "curl -s https://out-of-scope.example.net/admin",
			PositiveObs: "admin", CoverageEndpoint: "/api/x", VulnClass: "越权"}}}
	plan, _ := e.Plan(task)
	res, _ := e.Execute(task, plan)
	// 修复前：gatewayExecuteSteps 只查计划文本（放行），实际命令绕过治理门直接执行
	// 修复后：实际命令经治理门 → 范围外拒绝 → res.Status=blocked
	if res.Status == "succeeded" {
		t.Fatal("E3 范围外命令不得放行（治理门必须检查实际命令而非计划描述）")
	}
	if !strings.Contains(res.ReasonCode, "GOVERNANCE") && !strings.Contains(res.ReasonCode, "DENY") {
		t.Fatalf("E3 拒绝原因码应含 GOVERNANCE/DENY: %s", res.ReasonCode)
	}
}
