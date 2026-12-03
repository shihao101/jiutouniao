package engine

import (
	"sync"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 E4（三视角审计·工程 A2）：liveP 共享对象字段写 vs SaveProject marshal 的
// data race——HTTP 策略切换/熔断写字段、流水线 goroutine 全程 marshal。
// 修复后：全部字段写与 SaveProject 经同一 livePmu 串行化（-race 干净）。
func TestV820E4LivePRaceFree(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-E4", Target: "https://t.example.edu.cn/", Status: "running"}
	_ = st.SaveProject(p)
	if o.liveP == nil {
		o.liveP = map[string]*store.Project{}
	}
	o.liveP["P-E4"] = p
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			_ = o.saveLiveP(p)
		}
	}()
	for i := 0; i < 300; i++ {
		_ = o.SetAutoApprove("P-E4", "engine")
	}
	wg.Wait()
}
