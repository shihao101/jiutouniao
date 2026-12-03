package engine

// v8.6.0 G1 TDI 难度指数测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G1。
// TDI = 0.3·Horizon + 0.3·(1−Evidence) + 0.2·ContextLoad + 0.2·(1−HistoricalSuccess)
// 决策规则：>0.6 BFS；<0.3 DFS；0.3..0.6 DECIDE；>0.8 且尝试≥3 剪枝。
// 复活：剪枝分支出现 CRED 类新事实/新凭据满足前置条件时复活。

import (
	"math"
	"testing"

	"jiutouniao/internal/store"
)

func almost(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

// TestV860TDIComputation 四维加权精确计算（权重 0.3/0.3/0.2/0.2）。
func TestV860TDIComputation(t *testing.T) {
	// 全部乐观输入 → TDI 最低
	lo := ComputeTDI(TDIInputs{Horizon: 0.0, Evidence: 1.0, ContextLoad: 0.0, HistoricalSuccess: 1.0})
	if !almost(lo, 0.0) {
		t.Fatalf("全乐观 TDI 应为 0: %v", lo)
	}
	// 全部悲观输入 → TDI 最高
	hi := ComputeTDI(TDIInputs{Horizon: 1.0, Evidence: 0.0, ContextLoad: 1.0, HistoricalSuccess: 0.0})
	if !almost(hi, 1.0) {
		t.Fatalf("全悲观 TDI 应为 1: %v", hi)
	}
	// 中性输入 → 0.3*0.5+0.3*0.5+0.2*0.5+0.2*0.5 = 0.5
	mid := ComputeTDI(TDIInputs{Horizon: 0.5, Evidence: 0.5, ContextLoad: 0.5, HistoricalSuccess: 0.5})
	if !almost(mid, 0.5) {
		t.Fatalf("中性 TDI 应为 0.5: %v", mid)
	}
	// 权重验证：只改 Horizon 0→1，其余中性 → 0.5+0.3*0.5=0.65
	h := ComputeTDI(TDIInputs{Horizon: 1.0, Evidence: 0.5, ContextLoad: 0.5, HistoricalSuccess: 0.5})
	if !almost(h, 0.65) {
		t.Fatalf("Horizon 权重应为 0.3: %v", h)
	}
	// 只改 Evidence 0→1 → 0.5-0.3*0.5=0.35
	e := ComputeTDI(TDIInputs{Horizon: 0.5, Evidence: 1.0, ContextLoad: 0.5, HistoricalSuccess: 0.5})
	if !almost(e, 0.35) {
		t.Fatalf("Evidence 权重应为 0.3: %v", e)
	}
}

// TestV860TDIDecisionRules 决策规则边界。
func TestV860TDIDecisionRules(t *testing.T) {
	cases := []struct {
		tdi      float64
		attempts int
		want     string
	}{
		{0.61, 0, TDIBFS},
		{0.29, 0, TDIDFS},
		{0.45, 0, TDIDecide},
		{0.85, 3, TDIPrune},
		{0.85, 2, TDIBFS},   // >0.6 但尝试不足 → BFS
		{0.81, 3, TDIPrune}, // 边界 0.8 含
		{0.30, 0, TDIDecide},
		{0.60, 0, TDIDecide},
	}
	for _, c := range cases {
		if got := DecideAction(c.tdi, c.attempts); got != c.want {
			t.Fatalf("DecideAction(%.2f,%d) 应=%s 实=%s", c.tdi, c.attempts, c.want, got)
		}
	}
}

// TestV860TDIFromEntry 覆盖条目 → 四维输入映射（确定性）。
func TestV860TDIFromEntry(t *testing.T) {
	// 待续单元无证据无深度 → 高 TDI
	high := TDIFromEntry(&store.CoverageEntry{Status: "needs_follow_up", ObservedResult: "channel_blocked",
		Notes: "000 超时", Count: 5}, 0.5)
	if high <= 0.6 {
		t.Fatalf("阻塞待续单元应为高 TDI: %v", high)
	}
	// 确证漏洞带深度与证据引用 → 低 TDI
	low := TDIFromEntry(&store.CoverageEntry{Status: "vulnerable", Depth: "D3",
		Notes: "差分确证 evidence/s4-x.txt EV-123", Count: 2}, 0.8)
	if low >= 0.3 {
		t.Fatalf("确证带证据单元应为低 TDI: %v", low)
	}
	// 未测试单元 → horizon 维度最高（1.0；总分另受 ContextLoad 影响——设计内）
	ntEntry := &store.CoverageEntry{Status: "skipped", ObservedResult: "not_tested", Notes: "未开测"}
	nt := TDIFromEntry(ntEntry, 0.5)
	if tdiHorizon(ntEntry) != 1.0 {
		t.Fatalf("未测试单元 horizon 应为 1.0: %v", tdiHorizon(ntEntry))
	}
	_ = nt
}

// TestV860TDIRevive 剪枝分支遇新凭据类事实复活。
func TestV860TDIRevive(t *testing.T) {
	if !ShouldRevive("CRED", "authz-diff") {
		t.Fatalf("新 CRED 事实应复活凭据前置分支")
	}
	if !ShouldRevive("新凭据已入库", "sqlmap 提数") {
		t.Fatalf("凭据类新事实应复活")
	}
	if ShouldRevive("端口扫描完成", "nmap 结果") {
		t.Fatalf("非凭据类事实不应触发复活")
	}
}
