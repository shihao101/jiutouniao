package engine

import (
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 E7（三视角审计·工程 D5）：引擎协程顶层恢复——HTTP panic 有 net/http 兜底，
// 引擎协程任一 panic 即整进程崩溃（数百项目同进程）。捕获后响亮留痕 + 阶段转 failed。
func TestV820E7RecoverEnginePanic(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-E7", Target: "https://t.example.edu.cn/"}
	p.StageStates = map[string]*store.StageState{"s4": {Status: "running"}}
	_ = st.SaveProject(p)
	done := make(chan struct{})
	go func() {
		// v8.2.0 核对修正：defer LIFO——recover 先注册后执行，写完状态再 close(done)，
		// 消除测试自身读写的 race 窗口
		defer close(done)
		defer o.recoverEnginePanic(p, "s4", "test-site")
		panic("boom-test-panic")
	}()
	<-done
	if p.StageStates["s4"].Status != "failed" {
		t.Fatalf("panic 后阶段应转 failed，实际 %s", p.StageStates["s4"].Status)
	}
	tl, _ := st.ListTimeline(p.ID)
	found := false
	for _, e := range tl {
		if e.Event == "引擎协程异常" {
			found = true
		}
	}
	if !found {
		t.Fatal("panic 必须时间线留痕")
	}
}
