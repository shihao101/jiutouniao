package engine

// v9.5.0 P0-05 TaskGraph 调度器回归测试（方案 V1.0 §7.4/§7.5/§7.6）：
//   DAG-01 依赖传播：A→B→C 仅 A ready；A 成功后 B ready。
//   DAG-02 环依赖：提交拒绝并返回环路径。
//   DAG-05 租约：worker 崩溃后租约过期可重新领取；重领前重新授权检查（授权钩子）。
//   DAG-06 会话锁：共享身份的任务串行（同键互斥）。
//   DAG-07 预算：并发槽耗尽不再分配。
//   DAG-08 停止传播：Kill 全部取消。
//   （DAG-03/04 已由任务指纹 V2 覆盖；DAG 语义为纯逻辑调度器——与 Subtask 台账
//   渐进集成，方案 §11.1 不重写 orchestrator 主循环。）

import (
	"strings"
	"testing"
	"time"
)

func TestDAG01DependencyPropagation(t *testing.T) {
	g := NewTaskGraph()
	for _, id := range []string{"A", "B", "C"} {
		if errTxt := g.Submit(id, nil); errTxt != "" {
			t.Fatal(errTxt)
		}
	}
	if errTxt := g.AddEdge("A", "B"); errTxt != "" {
		t.Fatal(errTxt)
	}
	if errTxt := g.AddEdge("B", "C"); errTxt != "" {
		t.Fatal(errTxt)
	}
	ready := g.Ready()
	if len(ready) != 1 || ready[0] != "A" {
		t.Fatalf("DAG-01 初始仅 A ready，实得 %v", ready)
	}
	g.MarkSucceeded("A")
	ready = g.Ready()
	if len(ready) != 1 || ready[0] != "B" {
		t.Fatalf("DAG-01 A 成功后应仅 B ready，实得 %v", ready)
	}
	g.MarkSucceeded("B")
	ready = g.Ready()
	if len(ready) != 1 || ready[0] != "C" {
		t.Fatalf("DAG-01 B 成功后应仅 C ready，实得 %v", ready)
	}
}

func TestDAG02CycleRejected(t *testing.T) {
	g := NewTaskGraph()
	for _, id := range []string{"X", "Y", "Z"} {
		_ = g.Submit(id, nil)
	}
	_ = g.AddEdge("X", "Y")
	_ = g.AddEdge("Y", "Z")
	errTxt := g.AddEdge("Z", "X")
	if errTxt == "" || !strings.Contains(errTxt, "环") {
		t.Fatalf("DAG-02 环依赖提交应拒绝并返回环路径: %s", errTxt)
	}
}

func TestDAG05LeaseRecovery(t *testing.T) {
	g := NewTaskGraph()
	_ = g.Submit("W1", nil)
	// 领取租约
	if !g.Acquire("W1", "worker-1", 30*time.Second) {
		t.Fatal("空闲任务应可领取")
	}
	// 未过期：他人不可领
	if g.Acquire("W1", "worker-2", 30*time.Second) {
		t.Fatal("租约未过期他人不可领取")
	}
	// 过期：可重领（恢复语义）；重领前授权检查钩子被调用
	authChecked := false
	g.RecoveryAuthCheck = func(taskID string) error {
		authChecked = true
		return nil
	}
	g.nowFn = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if !g.Acquire("W1", "worker-2", 30*time.Second) {
		t.Fatal("DAG-05 租约过期后应可重新领取")
	}
	if !authChecked {
		t.Fatal("DAG-05 重领前必须重新执行授权检查（不复用旧 Permit）")
	}
}

func TestDAG06SessionLock(t *testing.T) {
	g := NewTaskGraph()
	_ = g.SubmitWithIdentity("S1", "identity:op")
	_ = g.SubmitWithIdentity("S2", "identity:op")
	// S1 持锁 → S2 排队
	g.LockIdentity("S1")
	if g.IdentityLockAvailable("S2") {
		t.Fatal("DAG-06 共享身份会话必须串行（同键互斥）")
	}
	// 释放 → 可用
	g.UnlockIdentity("S1")
	if !g.IdentityLockAvailable("S2") {
		t.Fatal("释放后应可用")
	}
}

func TestDAG07BudgetSlots(t *testing.T) {
	g := NewTaskGraph()
	g.SetConcurrencyLimit(2)
	_ = g.Submit("J1", nil)
	_ = g.Submit("J2", nil)
	_ = g.Submit("J3", nil)
	g.Acquire("J1", "w", time.Second)
	g.Acquire("J2", "w", time.Second)
	// 槽满：J3 不再分配
	if !g.BudgetExhausted() {
		t.Fatal("DAG-07 并发槽耗尽应标记预算耗尽")
	}
	// 释放一个 → 有槽
	g.MarkSucceeded("J1")
	if g.BudgetExhausted() {
		t.Fatal("释放槽后应可分配")
	}
}

func TestDAG08KillPropagation(t *testing.T) {
	g := NewTaskGraph()
	for _, id := range []string{"K1", "K2", "K3"} {
		_ = g.Submit(id, nil)
	}
	g.Acquire("K1", "w", time.Second)
	g.CancelAll("项目熔断")
	for _, id := range []string{"K1", "K2", "K3"} {
		if st := g.Status(id); st != TaskCancelled {
			t.Fatalf("DAG-08 Kill 后 %s 应 CANCELLED，实得 %s", id, st)
		}
	}
}
