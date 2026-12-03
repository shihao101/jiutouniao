package engine

// v9.6.3 终审并发回归：taskGraphs map 的 Kill 传播（遍历）与子任务建档（写入）并发——
// v9.6.2 引入 PropagateKillToTaskGraphs 后 map 无锁，数据竞争（race detector 捕获）。

import (
	"sync"
	"testing"
)

func TestV963TaskGraphsConcurrentAccess(t *testing.T) {
	o, _, p := v889Orch(t)
	o.taskGraphs = map[string]*TaskGraph{}
	var wg sync.WaitGroup
	// 并发：Kill 传播（遍历 map）× 12 个阶段建档（写 map）
	wg.Add(1)
	go func() {
		defer wg.Done()
		o.PropagateKillToTaskGraphs(p.ID)
	}()
	for _, stage := range []string{"s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12"} {
		wg.Add(1)
		go func(st string) {
			defer wg.Done()
			g := o.taskGraphFor(p.ID, st)
			_ = g.Submit("T-"+st, nil)
		}(stage)
	}
	wg.Wait()
}
