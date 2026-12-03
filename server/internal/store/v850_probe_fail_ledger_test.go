package store

// v8.5.0 终审 I-2 修复：合并语义击穿跨时点免测——同键合并时 ObservedResult 被最后一次覆盖，
// 通道失败证据丢失且其失败日仍借 FirstSeen 计入窗口。修复：探测失败台账 ProbeFailDays
// 只在观测为真实探测失败（undetermined_timeout/blocked_ratelimit）时按日累积（合并追加不覆盖），
// 通道阻断不产生台账条目——通道失败日不得充当免测窗口。

import (
	"testing"
	"time"
)

func TestProbeFailLedgerAccumulatesOnlyTrueProbes(t *testing.T) {
	defer restoreNow(setNow(""))()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// day1 通道阻断 → 不进台账
	setNow("2026-12-01T08:00:00Z")
	if _, err := s.UpsertCoverage(&CoverageEntry{ProjectID: "P", Stage: "s4",
		Endpoint: "https://h.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "channel_blocked", Notes: "TLS EOF"}); err != nil {
		t.Fatal(err)
	}
	// day2 真实探测失败 → 台账 [day2]
	setNow("2026-12-02T09:00:00Z")
	if _, err := s.UpsertCoverage(&CoverageEntry{ProjectID: "P", Stage: "s4",
		Endpoint: "https://h.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "undetermined_timeout", Notes: "timeout"}); err != nil {
		t.Fatal(err)
	}
	cov, err := s.ListCoverage("P")
	if err != nil || len(cov) != 1 {
		t.Fatalf("同键应合并为一条: %v %v", err, cov)
	}
	e := cov[0]
	if e.ObservedResult != "undetermined_timeout" {
		t.Fatalf("合并后 ObservedResult=最后一次: %s", e.ObservedResult)
	}
	if len(e.ProbeFailDays) != 1 || e.ProbeFailDays[0] != "2026-12-02" {
		t.Fatalf("台账应只含真实探测失败日 [day2]，实=%v", e.ProbeFailDays)
	}
	// day3 再一次真实失败 → 台账 [day2, day3]，attempts=2、窗口=2
	setNow("2026-12-03T10:00:00Z")
	if _, err := s.UpsertCoverage(&CoverageEntry{ProjectID: "P", Stage: "s4",
		Endpoint: "https://h.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "blocked_ratelimit", Notes: "ratelimit"}); err != nil {
		t.Fatal(err)
	}
	cov, _ = s.ListCoverage("P")
	if len(cov[0].ProbeFailDays) != 2 {
		t.Fatalf("两次真实失败应累积两天账: %v", cov[0].ProbeFailDays)
	}
}

func TestProbeFailLedgerInsertAndLegacy(t *testing.T) {
	defer restoreNow(setNow(""))()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 插入即真实失败 → 台账单日
	setNow("2026-12-05T08:00:00Z")
	if _, err := s.UpsertCoverage(&CoverageEntry{ProjectID: "P2", Stage: "s4",
		Endpoint: "https://k.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "undetermined_timeout", Notes: "x"}); err != nil {
		t.Fatal(err)
	}
	cov, _ := s.ListCoverage("P2")
	if len(cov[0].ProbeFailDays) != 1 || cov[0].ProbeFailDays[0] != "2026-12-05" {
		t.Fatalf("插入即失败应有单日台账: %v", cov[0].ProbeFailDays)
	}
	// 非 probe-fail 观测（negative_valid）不产生台账
	setNow("2026-12-06T08:00:00Z")
	if _, err := s.UpsertCoverage(&CoverageEntry{ProjectID: "P3", Stage: "s4",
		Endpoint: "https://m.com/", VulnClass: "信息泄露", Status: "no_issue_found",
		ObservedResult: "negative_valid", Notes: "ok", Classes: []string{"敏感文件/备份泄露"}}); err != nil {
		t.Fatal(err)
	}
	cov, _ = s.ListCoverage("P3")
	if len(cov[0].ProbeFailDays) != 0 {
		t.Fatalf("非失败观测不应有台账: %v", cov[0].ProbeFailDays)
	}
	_ = time.Now
}

// ---- 时钟注入助手（v8.5.0 I-2：台账日期来自 store.NowFunc，测试可注入） ----

func setNow(iso string) func() time.Time {
	if iso == "" {
		prev := NowFunc
		NowFunc = func() time.Time { return time.Now() }
		return prev
	}
	ts, _ := time.Parse(time.RFC3339, iso)
	prev := NowFunc
	NowFunc = func() time.Time { return ts }
	return prev
}

func restoreNow(prev func() time.Time) func() {
	return func() { NowFunc = prev }
}
