package engine

import (
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v8.2.0 S1 验收（行为级）：mock 项目 spawn 子代理后连续 poll 5 次——第 3 次后
// 仍能看到子代理终态（回放拦截不再冻结轮询）。
func TestV820S1SpawnPollFiveTimes(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	ap, _ := testApprover(t)
	o := &Orchestrator{store: st, exec: newTestExec(t, dir), bus: events.NewBus(), cfg: cfg, llm: llm.NewMock(), tokens: map[string]int64{}, approver: ap}
	p := &store.Project{ID: "P-S1B", Target: "http://127.0.0.1:1", Status: "running", AutoApprove: "all"}
	_ = st.SaveProject(p)

	if _, err := o.spawnSubAgent(testCtx(), p, "s4", "探测 /news?id=1", 2); err != nil {
		t.Fatal(err)
	}
	// 等子代理结束（mock 瞬时响应）
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if o.runningSubAgents(p.ID) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// 连续 poll 5 次：① 任一次不得出现回放冻结（♻ 回放拦截）；② 输出反映真实演化——
	// 首次收结果后后续 poll 返回「均已收结果并整合」（reported 旗标设计语义），而非
	// 永远冻结在首快照（S1 修复前第 3 次起被旧快照替代即缺陷形态）
	var outs []string
	for i := 0; i < 5; i++ {
		out := o.dispatch(testCtx(), p, "s4", mkCall("poll_subagents", "{}"))
		outs = append(outs, out)
		if strings.Contains(out, "回放拦截") {
			t.Fatalf("第 %d 次 poll 被回放冻结（S1 缺陷复现）: %s", i+1, out)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !strings.Contains(outs[0], "finished") {
		t.Fatalf("首次 poll 应看到子代理终态: %s", outs[0])
	}
	for i := 1; i < 5; i++ {
		if !strings.Contains(outs[i], "均已收结果并整合") {
			t.Fatalf("后续 poll 应返回实时整合态（历史计数），第 %d 次: %s", i+1, outs[i])
		}
	}
}
