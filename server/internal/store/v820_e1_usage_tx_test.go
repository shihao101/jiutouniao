package store

import (
	"path/filepath"
	"sync"
	"testing"
)

// v8.2.0 E1（三视角审计·工程 A1/E1）：用量账本单事务化——原 View 读+Update 写两个事务
// 的 read-modify-write 并发丢更新（token 少记 → 熔断线低估推迟甚至不触发）。
func TestV820E1UsageAtomic(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const goroutines, per = 8, 100
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				if _, err := s.AddUsageExt("P-E1", "s4", 10, 0, 0, 0); err != nil {
					t.Errorf("AddUsageExt: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	rec, err := s.GetUsage("P-E1")
	if err != nil {
		t.Fatal(err)
	}
	if rec.TotalTokens != int64(goroutines*per*10) {
		t.Fatalf("并发入账不得丢更新: got Total=%d want=%d", rec.TotalTokens, goroutines*per*10)
	}
	if rec.Calls != goroutines*per {
		t.Fatalf("调用计数不得丢: got %d want %d", rec.Calls, goroutines*per)
	}
}
