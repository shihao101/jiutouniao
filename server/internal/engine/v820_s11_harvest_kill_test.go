package engine

import (
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// v8.2.0 S11（三视角审计·实战 D-4）：代收口等子代理 90s 到点后必须 killSubAgents——
// 原实现「按放弃处理」不 kill，子代理跨阶段继续消费预算并污染下一阶段 poll。
func TestV820S11HarvestDeadlineKills(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-S11", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	// 注入一个假 running 子代理（无真实执行——运行态登记即被收割逻辑视为在途）
	o.subMu.Lock()
	if o.subRuns == nil {
		o.subRuns = map[string]map[string]*SubAgentRun{}
	}
	o.subRuns[p.ID] = map[string]*SubAgentRun{
		"sub-s4-1": {ID: "sub-s4-1", ProjectID: p.ID, Stage: "s4", Status: "running"},
	}
	o.subMu.Unlock()
	if n := o.runningSubAgents(p.ID); n != 1 {
		t.Fatalf("前置：应注入 1 个 running 子代理，实际 %d", n)
	}
	o.harvestDeadlineKill(testCtx(), p, "s4", 50*time.Millisecond)
	o.subMu.Lock()
	stt := o.subRuns[p.ID]["sub-s4-1"].Status
	o.subMu.Unlock()
	if stt != "killed" {
		t.Fatalf("90s 到点后子代理应被 kill，实际状态 %s", stt)
	}
}
