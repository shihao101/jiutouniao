package engine

// v8.6.0 G2/P1-9 失败归因分布测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G2/§二 S3。
// coverageStats 增 failure_attribution 三类：探索型（insufficient_exploration+not_tested）/
// 能力型（undetermined_timeout+blocked_ratelimit）/环境型（channel_blocked）。

import (
	"testing"

	"jiutouniao/internal/store"
)

func TestV860FailureAttribution(t *testing.T) {
	cov := []*store.CoverageEntry{
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "insufficient_exploration", Notes: "x"},
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "not_tested", Notes: "x"},
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "channel_blocked", Notes: "x"},
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "undetermined_timeout", Notes: "x"},
		{ProjectID: "P", Status: "needs_follow_up", ObservedResult: "blocked_ratelimit", Notes: "x"},
		{ProjectID: "P", Status: "vulnerable", Notes: "x"},
	}
	stats := computeCoverageStats(cov, []string{"a.com"})
	fa, ok := stats["failure_attribution"].(map[string]int)
	if !ok {
		t.Fatalf("stats 应含 failure_attribution: %v", stats["failure_attribution"])
	}
	if fa["探索型"] != 2 {
		t.Fatalf("探索型应=2: %v", fa)
	}
	if fa["能力型"] != 2 {
		t.Fatalf("能力型应=2: %v", fa)
	}
	if fa["环境型"] != 1 {
		t.Fatalf("环境型应=1: %v", fa)
	}
}
