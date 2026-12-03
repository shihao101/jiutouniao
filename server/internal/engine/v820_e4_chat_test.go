package engine

import (
	"fmt"
	"sync"
	"testing"

	"jiutouniao/internal/llm"
)

// v8.2.0 E4（三视角审计·工程 chat）：对话历史读改写整体持锁——原实现锁内读快照、
// 锁外跑完整轮 LLM 后整体回写，并发消息互相覆盖丢历史。
func TestV820E4ChatHistoryConcurrentSave(t *testing.T) {
	o, st := v48Orchestrator(t)
	_ = st
	c := &ChatSessions{orch: o}
	const n = 20 // 2×n=40 条 < chatHistoryCap=60——截断吞答是既有语义，并发丢答才是缺陷
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.saveTurnHistory("P-E4C", fmt.Sprintf("问题%d", i), fmt.Sprintf("回答%d", i))
		}(i)
	}
	wg.Wait()
	hist := c.loadFromStore("P-E4C")
	got := map[string]bool{}
	for _, m := range hist {
		got[m.Content] = true
	}
	missing := 0
	for i := 0; i < n; i++ {
		if !got[fmt.Sprintf("回答%d", i)] {
			missing++
		}
	}
	if missing > 0 {
		t.Fatalf("并发保存丢历史 %d/%d 条（读改写未整体持锁）", missing, n)
	}
	if len(hist) > chatHistoryCap {
		t.Fatalf("历史应按 chatHistoryCap 截断: %d", len(hist))
	}
}

var _ = llm.Message{}
