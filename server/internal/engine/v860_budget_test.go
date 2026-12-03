package engine

// v8.6.0 S2/P1-6 预算双池测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §二 S2。
// stageBudget 拆双池：探索池（s2 侦察/T0 类）不少于总额 40%，深化池不超过 60%；
// 回退开关 split_budget_v860=false 回单池（原行为）。

import (
	"testing"
)

// TestV860SplitBudgetPool 探索/深化双池分配。
func TestV860SplitBudgetPool(t *testing.T) {
	base := 100
	split := SplitStageBudget(base, "s4", true)
	// s4 倍增口径：总额=base×2=200；探索≥40%、深化≤60%、和=总额
	if split.Total != base*2 {
		t.Fatalf("s4 总额应为 base×2=200: %+v", split)
	}
	if split.Explore < split.Total*40/100 {
		t.Fatalf("探索池应不少于总额 40%%: %+v", split)
	}
	if split.Deepen > split.Total*60/100 {
		t.Fatalf("深化池应不超过 60%%: %+v", split)
	}
	if split.Explore+split.Deepen != split.Total {
		t.Fatalf("双池之和应等于原预算: %+v", split)
	}
	// 回退：split=false 时两池相等且等于总额（单池语义）
	legacy := SplitStageBudget(base, "s4", false)
	if legacy.Explore != split.Total || legacy.Deepen != split.Total {
		t.Fatalf("回退时应为单池语义（两字段各=总额）: %+v", legacy)
	}
	// s7 不倍增：base 单倍
	s7 := SplitStageBudget(base, "s7", true)
	if s7.Explore+s7.Deepen != base {
		t.Fatalf("s7 应为单倍预算: %+v", s7)
	}
}
