package engine

import (
	"testing"
)

// BUG-V101-015 回归（P0，baseline-1 真实执行首个抵达 S8 任务图消费时整进程崩溃，
// RestartCount 累积 7 次 crash loop）：
// payloadFromLabels 无 s8 分支 → s8 节点 Payload 恒为 nil → reportingEngine.Execute:708
// 直接解引用 task.Payload.ReportEvidenceRefs → SIGSEGV（addr=0x58）。
// 其余四引擎均有 task.Payload == nil 守卫（engines.go:276/343/443/593），唯独 reporting 漏。
// 本测试锁定：Payload=nil 时 Execute 不 panic、正常返回 succeeded 统计快照
// （E5 是账本聚合操作，与 E1/E2/E4 的 EMPTY_PAYLOAD→BLOCKED 语义不同）。
func TestV1015ReportingEngineNilPayload(t *testing.T) {
	o, _, p := v1001EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s8")
	if e == nil || e.Name() != "reporting" {
		t.Fatalf("s8 引擎路由异常: %+v", e)
	}
	task := emptyTask(o, p, "s8") // Payload: nil（payloadFromLabels 对 s8 恒返回 nil 的真实形态）
	plan, err := e.Plan(task)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatalf("Payload=nil 时 Execute 不得报错（更不得 panic）: %v", err)
	}
	if res == nil || res.Status != "succeeded" {
		t.Fatalf("Payload=nil 应正常返回 succeeded 快照，got %+v", res)
	}
	if res.Metrics == nil {
		t.Fatal("succeeded 快照应带 Metrics（keyFigures 委托）")
	}
}
