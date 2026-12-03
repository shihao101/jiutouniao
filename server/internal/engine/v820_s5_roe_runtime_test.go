package engine

import (
	"sync"
	"testing"
	"time"
)

// v8.2.0 S5（三视角审计·实战 B-3）：ROE 运行时门 per-project 化与加锁——
// 连接预算按项目独立计（A 项目扫描不得误拦 B 项目）；connLog/lastSilent 并发加锁。
func TestV820S5RoeRuntimePerProject(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.roeRuntime = NewROERuntimeEnforcer(&ROEProfile{Values: map[string]string{"max_conn_per_s": "2"}})
	ea := o.roeRuntimeFor("PA")
	eb := o.roeRuntimeFor("PB")
	if ea == nil || eb == nil {
		t.Fatal("per-project 实例应惰性创建")
	}
	if ea == eb {
		t.Fatal("不同项目应取独立实例")
	}
	if ea != o.roeRuntimeFor("PA") {
		t.Fatal("同项目应复用缓存实例")
	}
	now := time.Now()
	for i := 0; i < 2; i++ {
		if msg := ea.Check("s2", "nmap -sV t", now); msg != "" {
			t.Fatalf("预算内不应拦: %s", msg)
		}
	}
	if msg := ea.Check("s2", "nmap -sV t", now); msg == "" {
		t.Fatal("A 项目预算耗尽应拦")
	}
	if msg := eb.Check("s2", "nmap -sV t", now); msg != "" {
		t.Fatalf("B 项目独立预算不应被 A 项目误拦: %s", msg)
	}
}

func TestV820S5RoeRuntimeConcurrent(t *testing.T) {
	e := NewROERuntimeEnforcer(&ROEProfile{Values: map[string]string{"max_conn_per_s": "1000"}})
	var wg sync.WaitGroup
	now := time.Now()
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = e.Check("s2", "nmap -sV t", now)
				e.NoteCooldown(now)
			}
		}()
	}
	wg.Wait()
}
