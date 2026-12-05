package engine

import (
	"sync"
	"testing"
)

// BUG-V101-005 回归（v10.1.0 全流程验证，历史 BUG-CAND-05）：
// engineRegistry 惰性构建并发安全——多 goroutine 并发调用不竞争（-race 下验证），
// 且构建结果为非 nil 单例。
func TestV1010EngineRegistryConcurrent(t *testing.T) {
	o := &Orchestrator{}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := o.engineRegistry(); r == nil {
				t.Error("engineRegistry() returned nil")
			}
		}()
	}
	wg.Wait()
	if o.engRegistry == nil {
		t.Fatal("registry not built after concurrent access")
	}
}
