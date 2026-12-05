package engine

// v10.0.1 P0-03（方案 §2.2 R02）Scheduler 生命周期回归测试：
//   W-A 死锁复现：Worker 检测到项目 killed 后必须自行退出——StopScheduler 自等待
//       （Worker 在自身 goroutine 内调用 StopScheduler 等待自身 doneCh）不得死锁。
//   W-B 重复停止幂等：StopScheduler/StopScheduler/schedulerStopAll 重复调用不 panic 不死锁。
//   W-C 消费闭环：RunSchedulerOnce 必须 Acquire 租约（并发只有一个成功）、执行结果经
//       Engine.Validate、Plan/Execute 错误不得静默保留 READY。

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func v1001Orch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-SCH10", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestWA_SchedulerKillNoDeadlock W-A：项目 killed 时 Worker 必须真正退出——
// 终态不得残留任何 StartScheduler.func1 栈帧（原实现 Worker 在自身 goroutine 内调用
// StopScheduler 等待自身 doneCh，永久死锁泄漏；栈帧检测为确定性断言，不受 GC/定时器噪声影响）。
func TestWA_SchedulerKillNoDeadlock(t *testing.T) {
	o, st, p := v1001Orch(t)
	stuckFrames := func() int {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		return strings.Count(string(buf[:n]), "StartScheduler.func1")
	}
	// 第一轮：启动 → killed → Worker 应自行退出并从登记表清理
	o.StartScheduler(p.ID, 20*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	p.Status = "killed"
	_ = st.SaveProject(p)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !o.autoSchedulerRunning(p.ID) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	o.StopScheduler(p.ID) // 外部停止（幂等）：不得死锁
	time.Sleep(300 * time.Millisecond)
	if n := stuckFrames(); n != 0 {
		t.Fatalf("W-A 第一轮后残留 %d 个 Worker 栈帧（StopScheduler 自等待死锁未修复）", n)
	}
	// 第二轮：running → killed 复跑，验证修复后生命周期可重复
	p.Status = "running"
	_ = st.SaveProject(p)
	o.StartScheduler(p.ID, 30*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	p.Status = "killed"
	_ = st.SaveProject(p)
	time.Sleep(300 * time.Millisecond)
	o.StopScheduler(p.ID)
	time.Sleep(300 * time.Millisecond)
	if n := stuckFrames(); n != 0 {
		t.Fatalf("W-A 第二轮后残留 %d 个 Worker 栈帧（生命周期复跑死锁）", n)
	}
}

// TestWB_SchedulerStopIdempotent W-B：重复 Stop 与 StopAll 并发不 panic、不死锁。
func TestWB_SchedulerStopIdempotent(t *testing.T) {
	o, _, p := v1001Orch(t)
	o.StartScheduler(p.ID, 50*time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.StopScheduler(p.ID)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		o.schedulerStopAll()
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("W-B 重复停止死锁或 panic")
	}
}

// TestWC_RunSchedulerOnceAcquireLease W-C：Ready 节点执行前必须 Acquire 租约；
// 租约未过期时第二个 Worker 不得重复执行同一任务。
func TestWC_RunSchedulerOnceAcquireLease(t *testing.T) {
	o, st, p := v1001Orch(t)
	g := o.taskGraphFor(p.ID, "s1")
	g.Submit("T-lease-1", map[string]string{"value": "t.example.com", "kind": "domain"})
	_ = o.persistTaskGraph(st, p.ID, "s1", g)
	// 手动持租约（模拟另一 Worker 已领取且未过期）
	if !g.Acquire("T-lease-1", "worker-other", 5*time.Minute) {
		t.Fatal("预置租约应成功")
	}
	res := o.RunSchedulerOnce(p.ID)
	for _, r := range res {
		if r.TaskID == "T-lease-1" {
			t.Fatalf("W-C 他人租约未过期时不得重复执行：%+v", r)
		}
	}
}
