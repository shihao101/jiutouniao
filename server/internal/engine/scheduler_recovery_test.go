package engine

// v10.0.2 P0-07（修复指令测试矩阵 T15/T16）：Scheduler 并发与崩溃恢复回归。
//   T15 并发抢占：同一任务多 Worker 并发 Acquire 恰一个成功（run 后 Attempt=1）。
//   T16 崩溃恢复：Worker 崩溃遗留过期租约 → 新 Worker 恢复执行（Attempt 累计+持久化往返）。

import (
	"sync"
	"testing"
	"time"

)

func TestT15_ConcurrentAcquireSingleWinner(t *testing.T) {
	o, st, p := v1002PermitOrch(t)
	g := o.taskGraphFor(p.ID, "s1")
	g.Submit("T-T15", map[string]string{"value": "t.example.com", "kind": "domain"})
	var wg sync.WaitGroup
	winners := make([]string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if g.Acquire("T-T15", "worker-"+string(rune('A'+idx)), 5*time.Minute) {
				winners[idx] = "won"
			}
		}(i)
	}
	wg.Wait()
	won := 0
	for _, w := range winners {
		if w == "won" {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("T15 并发 Acquire 必须恰一个成功，实得 %d", won)
	}
	if n := g.nodes["T-T15"]; n.Attempt != 1 {
		t.Fatalf("T15 Attempt 应为 1，实得 %d", n.Attempt)
	}
	_ = st
}

func TestT16_CrashRecoveryExpiredLease(t *testing.T) {
	o, st, p := v1002PermitOrch(t)
	g := o.taskGraphFor(p.ID, "s1")
	g.Submit("T-T16", map[string]string{"value": "t16.example.com", "kind": "domain"})
	// Worker-A 领取（模拟执行中崩溃——租约不再续期）
	if !g.Acquire("T-T16", "worker-crashed", 60*time.Millisecond) {
		t.Fatal("预置租约应成功")
	}
	_ = o.persistTaskGraph(st, p.ID, "s1", g)
	attemptBefore := g.nodes["T-T16"].Attempt
	// 租约过期（崩溃后超时）→ 恢复
	time.Sleep(80 * time.Millisecond)
	// 快照往返：重启后从持久化恢复（Attempt/租约保留）
	g2, lerr := o.loadTaskGraph(st, p.ID, "s1")
	if lerr != "" {
		t.Fatal(lerr)
	}
	if g2.nodes["T-T16"].LeaseOwner != "worker-crashed" {
		t.Fatal("T16 恢复后租约持有者必须持久保留")
	}
	// 新 Worker 恢复执行：过期租约可被重新领取
	if !g2.Acquire("T-T16", "worker-recovered", 5*time.Minute) {
		t.Fatal("T16 过期租约必须可被新 Worker 恢复领取")
	}
	if g2.nodes["T-T16"].Attempt != attemptBefore+1 {
		t.Fatalf("T16 恢复后 Attempt 应累计 %d+1，实得 %d", attemptBefore, g2.nodes["T-T16"].Attempt)
	}
}
