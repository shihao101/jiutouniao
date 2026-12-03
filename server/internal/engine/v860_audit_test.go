package engine

// v8.6.0 自证加固测试——终审前自查的四处风险。

import (
	"context"
	"strings"
	"sync"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TestV860ConcurrentLedgerRW 并发子代理 update_coverage 时 decisions.json 与 tools.jsonl
// 的读改写不得互相覆盖（竞态防护：互斥锁串行化追加）。
func TestV860ConcurrentLedgerRW(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-RACE", Name: "并发账本", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			o.recordDecision(p, "s4", &store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
				Endpoint: "https://a.com/u" + string(rune('a'+n)), VulnClass: "业务逻辑",
				Status: "needs_follow_up", Notes: "并发", Count: 1})
		}(i)
	}
	wg.Wait()
	raw, err := o.exec.ReadFile(p.ID, "decisions.json")
	if err != nil {
		t.Fatalf("账本应存在: %v", err)
	}
	if strings.Count(raw, "\"branch\"") != 8 {
		t.Fatalf("8 次并发追加应全部保留: %d 条\n%.400s", strings.Count(raw, "\"branch\""), raw)
	}
}

// TestV860ChainStatusAtCreation 链卡创建时四态由 ClassifyChainStatus 判定（与 distance 自洽）：
// 声明原语不含 EXEC 且有缺 → incomplete_discovery；全部非 EXEC 已具备 → combination_failed。
func TestV860ChainStatusAtCreation(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-CS", Name: "链状态自洽", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// WRITE+SSRF+SQLI+CRED+AUTHZ 五原语齐（缺 EXEC）→ combination_failed，距离 1
	note := o.primitiveChainCards(p, "s5", "F-CS1",
		[]string{"WRITE", "SSRF", "SQLI", "CRED", "AUTHZ"})
	if !strings.Contains(note, "combination_failed") || !strings.Contains(note, "距 RCE 原语数 1") {
		t.Fatalf("五原语齐应 combination_failed 且距离 1: %s", note)
	}
}

// TestV860AttributionExcludesEmptyObserved 空观测的历史 needs_follow_up 不得计入探索型
//（防历史数据污染统计——只有显式 insufficient_exploration/not_tested 才算）。
func TestV860AttributionExcludesEmptyObserved(t *testing.T) {
	cov := []*store.CoverageEntry{
		{ProjectID: "P", Status: "needs_follow_up", Notes: "历史空观测"},
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "insufficient_exploration", Notes: "x"},
	}
	stats := computeCoverageStats(cov, []string{"a.com"})
	fa := stats["failure_attribution"].(map[string]int)
	if fa["探索型"] != 1 {
		t.Fatalf("空观测不得计入探索型: %v", fa)
	}
}

// TestV860BudgetPoolsWired 双池注入上下文包（防幽灵代码）——s4/s5 含预算双池行；
// 回退开关 split_budget_v860=false 时省略。
func TestV860BudgetPoolsWired(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-BPW", Name: "双池注入", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	pack := o.buildContextPack(p, "s4")
	if !strings.Contains(pack, "预算双池") {
		t.Fatalf("s4 包应含预算双池行: %.300s", pack)
	}
	f := false
	o.cfg.Guard.SplitBudgetV860 = &f
	pack2 := o.buildContextPack(p, "s4")
	if strings.Contains(pack2, "预算双池") {
		t.Fatalf("开关关闭应省略双池行")
	}
	_ = llm.ToolCall{}
	_ = context.Background()
}
