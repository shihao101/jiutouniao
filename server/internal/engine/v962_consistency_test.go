package engine

// v9.6.2 交叉核对回归测试（v9.6.0/v9.6.1 残余面）：
//   V1 ENG-08 Validate 生产消费挂接——引擎 Execute 成功后自校验 EvidenceRefs 存在性
//      （修复前 Validate 仅测试可达，生产链路零消费——死注入模式）。
//   V2 DAG-08 Kill 传播生产接线——项目熔断取消全部阶段任务图并持久化
//      （修复前 Kill 只级联子代理/异步/审批，任务图状态不在停止传播链）。

import (
	"testing"
)

// TestV1EngineExecuteSelfValidates V1：E3 Execute 返回的 succeeded 结果经内容级自校验
// （EvidenceRefs 真实性由引擎写回路径保障——伪造引用场景由 Validate 方法承载）。
func TestV1EngineExecuteSelfValidates(t *testing.T) {
	o, _, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-V1", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "匿名探测", Command: "echo probe-marker-v1",
			PositiveObs: "probe-marker-v1", CoverageEndpoint: "/api/x", VulnClass: "越权"}}}
	plan, _ := e.Plan(task)
	res, _ := e.Execute(task, plan)
	if res.Status != "succeeded" {
		t.Fatalf("前置：执行应成功: %s (%s)", res.Status, res.ReasonCode)
	}
	// Execute 自校验：EvidenceRefs 全部真实（self-validate 挂接断言——伪造引用不可能存活于 succeeded 结果）
	if len(res.EvidenceRefs) == 0 {
		t.Fatal("前置：E3 应产出证据引用")
	}
	if issues := o.validateEvidenceRefs(p.ID, res.EvidenceRefs); len(issues) > 0 {
		t.Fatalf("V1 succeeded 结果的 EvidenceRefs 必须全部真实（自校验挂接）: %v", issues)
	}
}

// TestV2KillPropagatesToTaskGraphs V2：项目熔断 → 全部阶段任务图 CancelAll + 持久化。
func TestV2KillPropagatesToTaskGraphs(t *testing.T) {
	o, st, p := v940EngOrch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	// 两个阶段图各有任务
	g4 := o.taskGraphFor(p.ID, "s4")
	_ = g4.Submit("T-S4", nil)
	g6 := o.taskGraphFor(p.ID, "s6")
	_ = g6.Submit("T-S6", nil)
	_ = o.persistTaskGraph(st, p.ID, "s4", g4)
	_ = o.persistTaskGraph(st, p.ID, "s6", g6)
	// Kill 传播（v9.5.1 Kill 的任务图接线）
	o.PropagateKillToTaskGraphs(p.ID)
	if s := g4.Status("T-S4"); s != TaskCancelled {
		t.Fatalf("V2 s4 图应 CANCELLED，实得 %s", s)
	}
	if s := g6.Status("T-S6"); s != TaskCancelled {
		t.Fatalf("V2 s6 图应 CANCELLED，实得 %s", s)
	}
	// 持久化：恢复后仍 CANCELLED（重启不复活）
	g4r, _ := o.loadTaskGraph(st, p.ID, "s4")
	if s := g4r.Status("T-S4"); s != TaskCancelled {
		t.Fatalf("V2 取消状态应持久化，实得 %s", s)
	}
}
