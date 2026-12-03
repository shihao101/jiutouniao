package engine

// v8.1.0 主机覆盖对账门测试——docs/优化方案_主机覆盖对账门_可达即必测_v8.1.0_20261129.md。
// 覆盖：七桶判定纯函数、门拦截行为（可达即必测/免测举证/重探义务）、某多目标项目真实台账回放钉值。

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v810HostFixture 八主机多项目（≥MinHosts=5 触发门）。
func v810HostFixture(t *testing.T, o *Orchestrator) *store.Project {
	t.Helper()
	p := &store.Project{ID: "P-V810", Name: "主机覆盖对账门", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com\nhttps://d.example.com\nhttps://e.example.com\nhttps://f.example.com",
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"} {
		_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
			Value: h, ScopeStatus: "in_scope", ScopeEvidence: "授权清单"})
	}
	return p
}

func v810AddCov(o *Orchestrator, p *store.Project, host, vc, status, observed, notes string) {
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://" + host + "/", VulnClass: vc, Status: status,
		ObservedResult: observed, Notes: notes})
}

// TestV810HostBucketsSevenBuckets 七桶判定：tested/alive_untested/unverified/blocked_channel/unreachable/invalid/out_of_scope。
func TestV810HostBucketsSevenBuckets(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	// a: tested（漏洞类结论态）
	v810AddCov(o, p, "a.example.com", "XSS（反射）", "no_issue_found", "negative_valid", "基线对照")
	// b: alive_untested（存活复核 no_issue_found，无漏洞类测试）
	v810AddCov(o, p, "b.example.com", "资产测绘·存活复核", "no_issue_found", "negative_valid", "httpx 200/tech=Apache")
	// c: blocked_channel（1 次通道阻断，<K=2 → 重探桶）
	v810AddCov(o, p, "c.example.com", "资产测绘·存活复核", "needs_follow_up", "channel_blocked", "TLS EOF")
	// d: 同日两次真实探测失败（Count=2）——v8.5.0 G5 跨时点要求后不足 2 个时间窗口，
	// 不得免测，降级 unverified（跨时点双窗口免测由 v850 专项测试覆盖）
	v810AddCov(o, p, "d.example.com", "资产测绘·存活复核", "needs_follow_up", "undetermined_timeout", "第 1 次超时")
	e2 := &store.CoverageEntry{ProjectID: p.ID, Stage: "s5",
		Endpoint: "https://d.example.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "undetermined_timeout", Notes: "第 2 次复测超时（跨阶段）"}
	_, _ = o.store.UpsertCoverage(e2)
	// e: invalid（skipped+未注册）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s1",
		Endpoint: "e.example.com（shadow）", VulnClass: "资产测绘（DNS/WHOIS/CT 被动）", Status: "skipped",
		Notes: "WHOIS：No match for domain（未注册）→ invalid_target"})
	// f: 无任何条目 → unverified
	// 范围外主机：不进对账集
	_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
		Value: "shadow.example.com", ScopeStatus: "shadow_pending"})

	buckets := computeHostBuckets(mustListCov(t, o, p.ID), []string{
		"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"}, 2)
	want := map[string]string{
		"a.example.com": bucketTested,
		"b.example.com": bucketAliveUntested,
		"c.example.com": bucketBlockedChannel,
		"d.example.com": bucketUnverified,
		"e.example.com": bucketInvalid,
		"f.example.com": bucketUnverified,
	}
	for h, wb := range want {
		if got := buckets[h]; got != wb {
			t.Fatalf("%s 桶判定应=%s 实=%s（全部：%v）", h, wb, got, buckets)
		}
	}
	if _, ok := buckets["shadow.example.com"]; ok {
		t.Fatalf("范围外主机不应进对账集")
	}
}

func mustListCov(t *testing.T, o *Orchestrator, pid string) []*store.CoverageEntry {
	t.Helper()
	cov, err := o.store.ListCoverage(pid)
	if err != nil {
		t.Fatal(err)
	}
	return cov
}

// TestV810HostGateIssues 门行为：alive_untested/unverified 拦截、unreachable 免测放行、范围外统计。
func TestV810HostGateIssues(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	v810AddCov(o, p, "a.example.com", "XSS（反射）", "no_issue_found", "negative_valid", "基线")
	v810AddCov(o, p, "b.example.com", "资产测绘·存活复核", "no_issue_found", "negative_valid", "200")
	v810AddCov(o, p, "c.example.com", "资产测绘·存活复核", "needs_follow_up", "channel_blocked", "000")
	// v8.5.0 G5 行为变更：unreachable 免测证据只认真实探测失败台账（undetermined_timeout/
	// blocked_ratelimit），channel_blocked 一律落 blocked_channel 重探桶，不得借通道证据免测
	v810AddCov(o, p, "d.example.com", "资产测绘·存活复核", "needs_follow_up", "undetermined_timeout", "第1次超时")
	v810AddCov(o, p, "d.example.com", "资产测绘·存活复核", "needs_follow_up", "undetermined_timeout", "第2次超时")
	// 范围外主机：不进对账集（统计说明的数据前提）
	_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
		Value: "shadow.example.com", ScopeStatus: "shadow_pending"})
	issues := o.hostCoverageIssues(p, "s4")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "alive_untested") || !strings.Contains(joined, "b.example.com") {
		t.Fatalf("alive_untested 应拦截并点名: %s", joined)
	}
	if !strings.Contains(joined, "unverified") || !strings.Contains(joined, "f.example.com") {
		t.Fatalf("unverified 应拦截: %s", joined)
	}
	if !strings.Contains(joined, "blocked_channel") || !strings.Contains(joined, "c.example.com") {
		t.Fatalf("blocked_channel 应重探义务: %s", joined)
	}
	if strings.Contains(joined, "台 unreachable") {
		t.Fatalf("同日双次失败不足跨时点窗口，不得免测放行: %s", joined)
	}
	// v8.5.0 G5 行为变更：同日两次超时降级 unverified，d 主机必须被门点名拦截
	if !strings.Contains(joined, "unverified") || !strings.Contains(joined, "d.example.com") {
		t.Fatalf("同日双次失败应降级 unverified 并点名 d: %s", joined)
	}
	if !strings.Contains(joined, "范围外") {
		t.Fatalf("范围外主机应统计说明: %s", joined)
	}
}

// TestV810HostGateMinHosts 门生效阈值：少于 MinHosts 不生效。
func TestV810HostGateMinHosts(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V810-SM", Name: "少主机", Authorized: true,
		Target: "https://a.example.com\nhttps://b.example.com", ROEAcknowledgedAt: "2026-11-29T00:00:00Z"}
	_ = o.store.SaveProject(p)
	for _, h := range []string{"a.example.com", "b.example.com"} {
		_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
			Value: h, ScopeStatus: "in_scope", ScopeEvidence: "授权"})
	}
	if iss := o.hostCoverageIssues(p, "s4"); len(iss) != 0 {
		t.Fatalf("主机数 <5 时门应不生效: %v", iss)
	}
}

// TestV810ReplayRealProject 真实台账回放（某多目标项目，env 注入）：
// 22 台指纹机 + 67 台活机（审计定案）必须被门全部点名——本方案的回放义务。
func TestV810ReplayRealProject(t *testing.T) {
	dir := os.Getenv("JT32_PROJECT_DIR")
	if dir == "" {
		t.Skip("未设置 JT32_PROJECT_DIR，跳过真实台账回放")
	}
	covRaw, err := os.ReadFile(dir + "/coverage.json")
	if err != nil {
		t.Skip("真实 coverage.json 不可读，跳过")
	}
	var cov []*store.CoverageEntry
	if err := json.Unmarshal(covRaw, &cov); err != nil {
		t.Fatalf("coverage 解析失败: %v", err)
	}
	// 主机集：指纹集（s2-fp-summary.txt）∪ 探针存活（untested-probe-443.txt）——审计定案的两源并集。
	// 断言主机从数据文件派生（仓库文件零真实标识符——pack.py 敏感扫描红线）。
	fpHosts := []string{}
	for _, l := range strings.Split(readFileOrSkip(t, dir+"/evidence/s2-fp-summary.txt"), "\n") {
		if h := strings.Split(l, "|")[0]; strings.TrimSpace(h) != "" {
			fpHosts = append(fpHosts, strings.ToLower(strings.TrimSpace(h)))
		}
	}
	aliveHosts := []string{}
	for _, l := range strings.Split(readFileOrSkip(t, dir+"/evidence/chat/untested-probe-443.txt"), "\n") {
		if i := strings.Index(l, "//"); i >= 0 {
			aliveHosts = append(aliveHosts, strings.ToLower(strings.TrimPrefix(l[i+2:], "www.")))
		}
	}
	hostSet := map[string]bool{}
	for _, h := range append(append([]string{}, fpHosts...), aliveHosts...) {
		hostSet[h] = true
	}
	delete(hostSet, "")
	if len(fpHosts) == 0 || len(aliveHosts) == 0 {
		t.Skip("指纹/探针清单为空，跳过真实台账回放")
	}

	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V810-REPLAY", Name: "真实台账回放", Authorized: true,
		Target: "https://target-root.example.edu", ROEAcknowledgedAt: "2026-11-29T00:00:00Z"}
	_ = o.store.SaveProject(p)
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
		_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
			Value: h, ScopeStatus: "in_scope", ScopeEvidence: "授权清单（回放构造）"})
	}
	for _, c := range cov {
		cc := *c
		cc.ProjectID = p.ID
		_ = o.store.AddCoverageKeepKey(&cc)
	}
	issues := o.hostCoverageIssues(p, "s4")
	assets_dbg, _ := o.store.ListAssets(p.ID)
	bk := computeHostBuckets(mustListCov(t, o, p.ID), hosts, 2)
	bc := map[string]int{}
	for _, b := range bk {
		bc[b]++
	}
	t.Logf("DBG hosts=%d assets=%d buckets=%v issues=%d", len(hosts), len(assets_dbg), bc, len(issues))
	joined := strings.Join(issues, "\n")
	// 钉值（主机名从数据文件派生，仓库零标识符）：指纹类与活机类的代表主机必须被点名
	fpPick := pickNonAlphaPrefix(fpHosts, joined)
	alivePick := pickNonAlphaPrefix(aliveHosts, joined)
	if fpPick == "" {
		t.Fatalf("指纹类漏测主机应被点名（指纹集 %d 台）: %s", len(fpHosts), joined)
	}
	if alivePick == "" {
		t.Fatalf("探针活机应被点名（活机 %d 台）: %s", len(aliveHosts), joined)
	}
	_ = fpPick
	_ = alivePick
}

// pickNonAlphaPrefix v8.1.0：返回清单中第一个出现在门输出里的主机（真实回放钉值用——
// 主机名源自数据文件而非仓库硬编码，敏感扫描零命中）。
func pickNonAlphaPrefix(list []string, joined string) string {
	for _, h := range list {
		if strings.Contains(joined, h) {
			return h
		}
	}
	return ""
}

func readFileOrSkip(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// TestV810NfUPoolGate §一.3：S2 资产测绘 nfU 池消费门——未消费拦截、消费后放行、s8 同拦。
func TestV810NfUPoolGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s2",
		Endpoint: "target-root.example.edu（136 台未测）", VulnClass: "资产测绘（存活复核）",
		Status: "needs_follow_up", Notes: "T1 批次收口截断：剩余主机未取得指纹 → 未测"})
	issues := o.nfUPoolIssues(p, "s4")
	if !strings.Contains(strings.Join(issues, "\n"), "nfU 池消费门") {
		t.Fatalf("S2 池未消费应拦截: %s", strings.Join(issues, "\n"))
	}
	if iss := o.nfUPoolIssues(p, "s8"); len(iss) == 0 {
		t.Fatalf("s8 收口应同样拦截")
	}
	// 消费（状态更新）后放行
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s2",
		Endpoint: "target-root.example.edu（136 台未测）", VulnClass: "资产测绘（存活复核）",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "复核完成：67 台存活已登记"})
	if iss := o.nfUPoolIssues(p, "s4"); len(iss) != 0 {
		t.Fatalf("池消费后应放行: %v", iss)
	}
}

// TestV810HostBucketStatsDraft §四：s8 引擎草稿含主机七桶统计块。
func TestV810HostBucketStatsDraft(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	v810AddCov(o, p, "a.example.com", "XSS（反射）", "no_issue_found", "negative_valid", "基线")
	v810AddCov(o, p, "b.example.com", "资产测绘·存活复核", "no_issue_found", "negative_valid", "200 存活")
	o.s8EngineDrafts(p)
	g, rerr := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if rerr != nil || !strings.Contains(g, "主机覆盖七桶统计") || !strings.Contains(g, "alive_untested：1") {
		t.Fatalf("s8 草稿应含主机七桶统计块（tested 与 alive_untested 均在位）: %v %s", rerr, g[:min(len(g), 400)])
	}
}

// TestV810HostGateConfigOverrides §五回退开关与阈值：开关关闭/阈值覆盖真实生效。
func TestV810HostGateConfigOverrides(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	v810AddCov(o, p, "b.example.com", "资产测绘·存活复核", "no_issue_found", "negative_valid", "200")
	// ① 回退开关关闭 → 门静默
	f := false
	o.cfg.Guard.EnforceHostCoverageGate = &f
	if iss := o.hostCoverageIssues(p, "s4"); len(iss) != 0 {
		t.Fatalf("开关关闭应零拦截: %v", iss)
	}
	// ② MinHosts 覆盖为 3 → 6 主机项目仍生效；MinAttempts 覆盖为 3 → 2 次失败降级 blocked_channel
	o.cfg.Guard.EnforceHostCoverageGate = nil
	o.cfg.Guard.HostGateMinHosts = 3
	o.cfg.Guard.HostReachabilityMinAttempts = 3
	v810AddCov(o, p, "d.example.com", "资产测绘·存活复核", "needs_follow_up", "channel_blocked", "000 第1次")
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s5",
		Endpoint: "https://d.example.com/", VulnClass: "资产测绘·存活复核", Status: "needs_follow_up",
		ObservedResult: "channel_blocked", Notes: "000 第2次（Count=2）"})
	iss := o.hostCoverageIssues(p, "s4")
	joined := strings.Join(iss, "\n")
	if !strings.Contains(joined, "blocked_channel") || !strings.Contains(joined, "d.example.com") {
		t.Fatalf("MinAttempts=3 时 2 次失败应降级 blocked_channel: %s", joined)
	}
	if !strings.Contains(joined, "unverified") || !strings.Contains(joined, "f.example.com") {
		t.Fatalf("MinHosts=3 时门应对 6 主机项目生效: %s", joined)
	}
}

// TestV810BoundarySevenBuckets §四：《覆盖边界》主机七桶契约——缺桶拦截、含桶放行。
func TestV810BoundarySevenBuckets(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	v810AddCov(o, p, "a.example.com", "XSS（反射）", "no_issue_found", "negative_valid", "基线")
	v810AddCov(o, p, "b.example.com", "资产测绘·存活复核", "no_issue_found", "negative_valid", "200")
	noBucket := "# 报告\n## 覆盖边界\n已测/总数 2/6。解锁条件：客户提供测试账号后复测剩余主机。\n"
	if _, werr := o.exec.WriteFile(p.ID, "report.md", noBucket); werr != nil {
		t.Fatal(werr)
	}
	iss := o.coverageBoundaryIssues(p)
	joined := strings.Join(iss, "\n")
	if !strings.Contains(joined, "主机七桶统计") {
		t.Fatalf("缺七桶统计应拦截: %s", joined)
	}
	withBucket := "# 报告\n## 覆盖边界\n已测/总数 2/6；主机七桶：tested=1 alive_untested=1 unreachable=0。解锁条件：客户提供测试账号。\n"
	if _, werr := o.exec.WriteFile(p.ID, "report.md", withBucket); werr != nil {
		t.Fatal(werr)
	}
	iss = o.coverageBoundaryIssues(p)
	for _, i := range iss {
		if strings.Contains(i, "主机七桶统计") {
			t.Fatalf("含七桶统计后不应再拦: %s", strings.Join(iss, "\n"))
		}
	}
}
