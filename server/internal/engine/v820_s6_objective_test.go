package engine

import (
	"testing"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v8.2.0 S6（三视角审计·实战 D-2）：子代理派发目标截断显性化——上限提至 2000；
// 仍超限时回执显式标注（派发判据残缺不得静默）。
func TestV820S6ObjectiveTruncationVisible(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	ap, st2 := testApprover(t)
	_ = st2
	o := &Orchestrator{store: st, exec: newTestExec(t, dir), bus: events.NewBus(), cfg: cfg, llm: llm.NewMock(), tokens: map[string]int64{}, approver: ap}
	p := &store.Project{ID: "P-S6", Target: "https://t.example.edu.cn/", Status: "running", AutoApprove: "all"}
	_ = st.SaveProject(p)

	obj := make([]rune, 0, 4000)
	for i := 0; i < 4000; i++ {
		obj = append(obj, '测')
	}
	msg, err := o.spawnSubAgent(testCtx(), p, "s4", string(obj), 5)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(msg, "截断至 2000") {
		t.Fatalf("超长派发回执必须显式标注截断: %s", tail(msg))
	}
	o.subMu.Lock()
	objLen := 0
	for _, m := range o.subRuns {
		for _, r := range m {
			objLen = len([]rune(r.Objective))
		}
	}
	o.subMu.Unlock()
	if objLen < 1900 || objLen > 2001 {
		t.Fatalf("objective 上限应提至 2000（truncate 带省略号容差），实际 %d", objLen)
	}
	// 收尾：终止在途子代理并等待其退出——否则 goroutine 可能在 t.TempDir 清理时仍在写盘
	// （CI 慢环境实测 "TempDir RemoveAll cleanup: directory not empty"；本地快所以掩盖）。
	o.finishRun(p.ID)
	deadline := time.Now().Add(3 * time.Second)
	for o.runningSubAgents(p.ID) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // 宽限：让 goroutine 完成最后一次写盘后退出
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
func tail(s string) string {
	if len(s) > 200 {
		return s[len(s)-200:]
	}
	return s
}
