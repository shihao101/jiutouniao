package engine

// v8.5.0 G5 七桶桶序修复测试——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §0.3 L3/§一 G5。
// 行为变更（计划内）：channel_blocked 不再计入 unreachable 失败台账（failCount 只计
// undetermined_timeout/blocked_ratelimit），且 channelBlk 分支先于 failCount 判定——
// 通道阻断主机一律落 blocked_channel 临时桶（强制重探），不得借通道失败证据免测。

import (
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func v850HostFixture(t *testing.T, o *Orchestrator, hosts []string) *store.Project {
	t.Helper()
	p := &store.Project{ID: "P-V850-HG", Name: "七桶桶序", Authorized: true,
		Target: "https://h1.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
			Value: h, ScopeStatus: "in_scope", ScopeEvidence: "授权清单"})
	}
	return p
}

func v850AddObs(o *Orchestrator, p *store.Project, host, observed string, count int) {
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://" + host + "/", VulnClass: "资产测绘·存活复核",
		Status: "needs_follow_up", ObservedResult: observed, Notes: "v850 桶序测试", Count: count})
}

// TestV850ChannelBlockedNeverUnreachable 通道阻断无论累计多少次都不落 unreachable 免测桶。
func TestV850ChannelBlockedNeverUnreachable(t *testing.T) {
	o, _ := v48Orchestrator(t)
	hosts := []string{"h1.example.com", "h2.example.com"}
	p := v850HostFixture(t, o, hosts)
	// h1: 同键 3 次投递合并为单条 Count=3 的 channel_blocked——旧行为 failCount=3≥K 误落 unreachable
	v850AddObs(o, p, "h1.example.com", "channel_blocked", 1)
	v850AddObs(o, p, "h1.example.com", "channel_blocked", 1)
	v850AddObs(o, p, "h1.example.com", "channel_blocked", 1)
	// h2: 同键 2 次投递合并为单条 Count=2 的 channel_blocked——旧行为单条即免测
	v850AddObs(o, p, "h2.example.com", "channel_blocked", 1)
	v850AddObs(o, p, "h2.example.com", "channel_blocked", 1)

	buckets := computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2)
	if got := buckets["h1.example.com"]; got != bucketBlockedChannel {
		t.Fatalf("h1 三次通道阻断应落 blocked_channel 重探桶，实=%s（全量：%v）", got, buckets)
	}
	if got := buckets["h2.example.com"]; got != bucketBlockedChannel {
		t.Fatalf("h2 单条 Count=2 通道阻断应落 blocked_channel，实=%s", got)
	}
}

// TestV850UnreachableOnlyTrueProbes 免测证据只认真实探测失败台账，且同日多次失败不足以免测
// （跨时点要求由 TestV850UnreachableNeedsCrossTimeWindows 以双窗口夹具覆盖）。
func TestV850UnreachableOnlyTrueProbes(t *testing.T) {
	o, _ := v48Orchestrator(t)
	hosts := []string{"t3.example.com", "t4.example.com"}
	p := v850HostFixture(t, o, hosts)
	// t3: 通道阻断与超时同键交替投递（合并后 ObservedResult=channel_blocked）→ blocked_channel
	// （通道证据不参与免测，且通道桶优先于失败台账）
	v850AddObs(o, p, "t3.example.com", "undetermined_timeout", 1)
	v850AddObs(o, p, "t3.example.com", "channel_blocked", 1)
	// t4: 超时×1（<K）→ unverified
	v850AddObs(o, p, "t4.example.com", "undetermined_timeout", 1)

	buckets := computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2)
	want := map[string]string{
		"t3.example.com": bucketBlockedChannel,
		"t4.example.com": bucketUnverified,
	}
	for h, wb := range want {
		if got := buckets[h]; got != wb {
			t.Fatalf("%s 桶应=%s 实=%s（全量：%v）", h, wb, got, buckets)
		}
	}
}

// TestV850UnreachableNeedsCrossTimeWindows v8.5.0 G5 配套：unreachable 免测证据必须是跨时点
// 台账——同日多次失败（Count 累加）只证明"当天不通"，不证明"持续不通"；不足 K 个不同
// 时间窗口者降级 unverified（自动被门拦截），不得免测。
func TestV850UnreachableNeedsCrossTimeWindows(t *testing.T) {
	day := func(s string) time.Time { ts, _ := time.Parse(time.RFC3339, s); return ts }
	fail := func(projectID, host, dayA, dayB string) *store.CoverageEntry {
		return &store.CoverageEntry{ProjectID: projectID, Stage: "s4",
			Endpoint: "https://" + host + "/", VulnClass: "资产测绘·存活复核",
			Status: "needs_follow_up", ObservedResult: "undetermined_timeout",
			Notes: "v850 跨时点测试", Count: 1,
			FirstSeen: day(dayA), LastSeen: day(dayB)}
	}
	cov := []*store.CoverageEntry{
		// w1: 两条失败台账分布在两个不同日期 → 2 窗口 ≥K=2 → unreachable
		fail("P", "w1.example.com", "2026-11-30T08:00:00Z", "2026-11-30T08:00:00Z"),
		fail("P", "w1.example.com", "2026-12-01T09:00:00Z", "2026-12-01T09:00:00Z"),
		// w2: 单条 Count=2 同日失败（FirstSeen=LastSeen 同日）→ 1 窗口 <K → unverified
		{ProjectID: "P", Stage: "s4", Endpoint: "https://w2.example.com/", VulnClass: "资产测绘·存活复核",
			Status: "needs_follow_up", ObservedResult: "undetermined_timeout", Notes: "同日两次", Count: 2,
			FirstSeen: day("2026-11-30T08:00:00Z"), LastSeen: day("2026-11-30T08:30:00Z")},
		// w3: 单条跨两日（FirstSeen 与 LastSeen 不同日）→ 2 窗口 → unreachable
		{ProjectID: "P", Stage: "s4", Endpoint: "https://w3.example.com/", VulnClass: "资产测绘·存活复核",
			Status: "needs_follow_up", ObservedResult: "undetermined_timeout", Notes: "跨日", Count: 2,
			FirstSeen: day("2026-11-30T08:00:00Z"), LastSeen: day("2026-12-01T08:00:00Z")},
	}
	hosts := []string{"w1.example.com", "w2.example.com", "w3.example.com"}
	buckets := computeHostBuckets(cov, hosts, 2)
	want := map[string]string{
		"w1.example.com": bucketUnreachable,
		"w2.example.com": bucketUnverified,
		"w3.example.com": bucketUnreachable,
	}
	for h, wb := range want {
		if got := buckets[h]; got != wb {
			t.Fatalf("%s 桶应=%s 实=%s（全量：%v）", h, wb, got, buckets)
		}
	}
}

// TestV850MergeSemanticsNoChannelWindow 终审 I-2：同键合并覆盖 ObservedResult 后，
// 通道失败日不得借 FirstSeen 充当免测窗口——台账 ProbeFailDays 只含真实探测失败日。
func TestV850MergeSemanticsNoChannelWindow(t *testing.T) {
	o, _ := v48Orchestrator(t)
	hosts := []string{"m1.example.com", "m2.example.com", "m3.example.com"}
	p := v850HostFixture(t, o, hosts)

	// m1: day1 通道阻断 → day2 真实失败（同键合并，ObservedResult=timeout）
	prev := store.NowFunc
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-01T08:00:00Z"); return ts }
	v850AddObs(o, p, "m1.example.com", "channel_blocked", 1)
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-02T09:00:00Z"); return ts }
	v850AddObs(o, p, "m1.example.com", "undetermined_timeout", 1)
	store.NowFunc = prev

	// m2: 两次真实失败跨两日 → unreachable（台账双日）
	prev = store.NowFunc
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-01T08:00:00Z"); return ts }
	v850AddObs(o, p, "m2.example.com", "undetermined_timeout", 1)
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-02T09:00:00Z"); return ts }
	v850AddObs(o, p, "m2.example.com", "undetermined_timeout", 1)
	store.NowFunc = prev

	// m3: 纯通道阻断跨两日 → blocked_channel（绝不免测）
	prev = store.NowFunc
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-01T08:00:00Z"); return ts }
	v850AddObs(o, p, "m3.example.com", "channel_blocked", 1)
	store.NowFunc = func() time.Time { ts, _ := time.Parse(time.RFC3339, "2026-12-02T09:00:00Z"); return ts }
	v850AddObs(o, p, "m3.example.com", "channel_blocked", 1)
	store.NowFunc = prev

	buckets := computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2)
	want := map[string]string{
		"m1.example.com": bucketUnverified, // 仅 1 次真实失败 → 不足以免测
		"m2.example.com": bucketUnreachable,
		"m3.example.com": bucketBlockedChannel,
	}
	for h, wb := range want {
		if got := buckets[h]; got != wb {
			t.Fatalf("%s 桶应=%s 实=%s（全量：%v）", h, wb, got, buckets)
		}
	}
}

// TestV850HostGateRollbackSwitch 终审 I-5：host_gate_ordered_buckets=false 恢复旧口径——
// channel_blocked 计入失败台账、窗口取 FirstSeen/LastSeen、failCount 分支先于通道桶。
func TestV850HostGateRollbackSwitch(t *testing.T) {
	o, _ := v48Orchestrator(t)
	f := false
	o.cfg.Guard.HostGateOrderedBuckets = &f
	hosts := []string{"r1.example.com"}
	p := v850HostFixture(t, o, hosts)
	v850AddObs(o, p, "r1.example.com", "channel_blocked", 1)
	v850AddObs(o, p, "r1.example.com", "channel_blocked", 1)
	// 旧口径：channel 计入 failCount=2≥K，且 failCount 分支先于通道桶 → unreachable
	//（与 hostCoverageIssues 接线一致：开关关闭时显式传 orderedBuckets=false）
	buckets := computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2, hostGateOpts{orderedBuckets: false})
	if got := buckets["r1.example.com"]; got != bucketUnreachable {
		t.Fatalf("回退开关关闭应恢复旧口径（unreachable）: %s", got)
	}
	// 开关默认恢复 true → 新口径 blocked_channel
	o.cfg.Guard.HostGateOrderedBuckets = nil
	buckets = computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2)
	if got := buckets["r1.example.com"]; got != bucketBlockedChannel {
		t.Fatalf("默认开关应恢复新口径（blocked_channel）: %s", got)
	}
}
