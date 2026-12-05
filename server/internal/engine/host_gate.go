package engine

// v8.1.0 主机覆盖对账门（可达即必测）——docs/优化方案_主机覆盖对账门_可达即必测_v8.1.0_20261129.md。
// 需求（用户定案）：多目标下只有对应目标不可达才可以不进行测试，目标可达的地址都需要测试。
// 实证根因（多目标实战项目实测）：指纹与探针输入集合互斥（指纹主机被构造性排除）、
// 部分指纹主机零处置零理由、探针实测存活的多数主机零测试转轮、批次收口截断后登记条目长期无消费、
// 单次通道阻断被当成永久不可达（假阳性跨阶段存活）。覆盖漏斗是模型叙述而非引擎导出。
//
// 设计：七桶模型（每台解析主机必须落桶）+ 免测举证责任倒置——
//   tested            ✅免测（任意漏洞类覆盖单元词边界命中，结论态）
//   alive_untested    ❌必测（任何响应/指纹证据可达 + 无结论态测试单元；指纹机自动入此桶）
//   unverified        ❌必探必测（台账在册 + 零 coverage 引用；零台账不是免测理由）
//   blocked_channel   ❌临时桶（observed_result=channel_blocked；重探义务）
//   unreachable       ✅唯一免测桶（≥K 次跨时点探测失败的台账证据）
//   out_of_scope      ✅（ROE/scope 排除——不进对账集，仅统计）
//   invalid           ✅（域名未注册/无效——skipped+invalid 留痕）
// 三条铁律：可达即必测；免测须举证（unreachable ≥K 次跨时点台账条目）；零台账默认必探。

import (
	"fmt"
	"sort"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// hostBucket 七桶枚举值（对外展示/统计口径）。
const (
	bucketTested         = "tested"
	bucketAliveUntested  = "alive_untested"
	bucketUnverified     = "unverified"
	bucketBlockedChannel = "blocked_channel"
	bucketUnreachable    = "unreachable"
	bucketOutOfScope     = "out_of_scope"
	bucketInvalid        = "invalid"
)

// isHostAsset v8.1.0：资产值是否为主机形态（域名；hostRe 的 TLD 白名单天然排除裸 IP——
// IP 主机不进本门对账，由范围门/主机池边另行管辖）。
func isHostAsset(a *store.Asset) bool {
	v := strings.ToLower(strings.TrimSpace(a.Value))
	return hostRe.MatchString(v)
}

// hostTestCategories 计入"已测试"的 category 集合（vuln/persist/foothold——
// 资产测绘类是探测不是测试，只用于定 alive/unreachable 桶）。
func isTestCategory(cat string) bool {
	return cat == "vuln" || cat == "persist" || cat == "foothold"
}

// hostEntryCorpus 条目可匹配语料（targets[] 显式优先——G1 写侧同款）。
func hostEntryCorpus(c *store.CoverageEntry) string {
	parts := []string{c.Endpoint, c.Param, c.VulnClass, c.Notes}
	if len(c.Targets) > 0 {
		parts = append(parts, strings.Join(c.Targets, "\x00"))
	}
	return strings.ToLower(strings.Join(parts, "\x00"))
}

// hostMatched 条目是否归属主机（词边界 + 原值/精确键双候选——与 covEntryTargets 同族口径）。
func hostMatched(c *store.CoverageEntry, host string) bool {
	corpus := normCovText(hostEntryCorpus(c))
	nt := normCovText(host)
	if nt == "" {
		return false
	}
	for _, cand := range []string{nt, normCovText(canonicalTargetKey(nt))} {
		if cand == "" {
			continue
		}
		if wordBoundaryContains(corpus, cand) {
			return true
		}
	}
	return false
}

// hostGateOpts v8.5.0 终审 I-5：回退开关载体（variadic 保持既有调用签名）。
type hostGateOpts struct {
	orderedBuckets bool // true=G5 新口径（通道桶前置+台账优先）；false=旧口径回退
}

// computeHostBuckets v8.1.0 核心纯函数：主机 → 七桶判定（可注入条目，测试/回放挂点）。
// 判定顺序（首个命中即桶）：out_of_scope→invalid→tested→alive_untested→
// unreachable(≥K 次跨时点失败台账)→blocked_channel→unverified。
// 范围外主机不在返回集（调用方另行统计）；hostSet 为空时返回空表。
// v8.5.0 终审 I-5：opts.orderedBuckets=false 恢复旧口径（channel_blocked 计入失败台账、
// 窗口取 FirstSeen/LastSeen、failCount 分支先于通道桶）。
func computeHostBuckets(cov []*store.CoverageEntry, hosts []string, minAttempts int, opts ...hostGateOpts) map[string]string {
	ordered := true
	for _, op := range opts {
		ordered = op.orderedBuckets
	}
	out := map[string]string{}
	if len(hosts) == 0 {
		return out
	}
	// 每主机的证据聚合（单遍扫描）
	type agg struct {
		tested      bool
		invalid     bool
		alive       bool
		channelBlk  bool
		failCount   int // 探测失败尝试总数（ΣCount——UpsertCoverage 同键合并保留每次尝试）
		failWindows map[string]bool
	}
	aggs := map[string]*agg{}
	seen := map[string]bool{}
	for _, h := range hosts {
		nh := normCovText(canonicalTargetKey(h))
		if nh == "" {
			nh = normCovText(h)
		}
		if nh == "" || seen[nh] {
			continue
		}
		seen[nh] = true
		aggs[nh] = &agg{failWindows: map[string]bool{}}
		out[nh] = "" // 先占位（主机集合语义）
	}
	for i := range cov {
		c := cov[i]
		for nh, a := range aggs {
			if !hostMatched(c, nh) {
				continue
			}
			cat := c.Category
			if cat == "" {
				cat = store.CategoryForVulnClass(c.VulnClass)
			}
			if c.Status == "skipped" {
				notes := strings.ToLower(c.Notes)
				if strings.Contains(notes, "reason=invalid_target") || strings.Contains(notes, "未注册") ||
					strings.Contains(notes, "无效目标") || strings.Contains(notes, "no match") {
					a.invalid = true
				}
			}
			if isTestCategory(cat) &&
				(c.Status == "vulnerable" || c.Status == "no_issue_found" || c.Status == "ruled_out" || c.Status == "waf_blocked") {
				a.tested = true
			}
			if cat == "vuln" || cat == "persist" || cat == "foothold" ||
				c.Status == "vulnerable" || c.Status == "waf_blocked" ||
				(c.Status == "no_issue_found" && c.ObservedResult == "negative_valid") ||
				c.ObservedResult == "blocked_waf" {
				a.alive = true
			}
			if c.ObservedResult == "channel_blocked" {
				a.channelBlk = true
			}
			// 探测失败台账：v8.5.0 终审 I-2——台账（ProbeFailDays）优先，attempts=条数、
			// 窗口=去重 UTC 日；台账只由真实探测失败观测累积（通道阻断不入账），修复
			// 「同键合并覆盖 ObservedResult 后通道失败日借 FirstSeen 充当免测窗口」。
			// 旧数据（无台账）回退 legacy：ObservedResult 判定 + Count/FirstSeen/LastSeen。
			// 终审 I-5：orderedBuckets=false 时整体回退旧口径（channel 计入失败台账）。
			if !ordered && c.ObservedResult == "channel_blocked" {
				a.failCount += c.Count
			} else if len(c.ProbeFailDays) > 0 {
				a.failCount += len(c.ProbeFailDays)
				for _, d := range c.ProbeFailDays {
					a.failWindows[d] = true
				}
			} else if c.ObservedResult == "undetermined_timeout" || c.ObservedResult == "blocked_ratelimit" {
				a.failCount += c.Count // 每次投递=一次尝试（同键合并保留尝试次数）
				// v8.5.0 G5 配套：免测须跨时点举证——同日多次失败只证明"当天不通"，
				// 记录失败证据的全部 UTC 日期（FirstSeen/LastSeen），窗口数 <K 不得免测
				if !c.FirstSeen.IsZero() {
					a.failWindows[c.FirstSeen.UTC().Format("2006-01-02")] = true
				}
				if !c.LastSeen.IsZero() {
					a.failWindows[c.LastSeen.UTC().Format("2006-01-02")] = true
				}
			}
		}
	}
	for nh, a := range aggs {
		switch {
		case a.invalid:
			out[nh] = bucketInvalid
		case a.tested:
			out[nh] = bucketTested
		case a.alive:
			out[nh] = bucketAliveUntested
		case ordered && a.channelBlk:
			// v8.5.0 G5：通道阻断桶先于免测判定——存在通道阻断证据的主机一律重探，
			// 即使同时有足额真实探测失败台账（换通道可能就是可达前提）。
			// 终审 I-5：ordered=false 回退旧序（免测分支先行，见 unreachable case）。
			out[nh] = bucketBlockedChannel
		case a.failCount >= minAttempts && (ordered && len(a.failWindows) >= minAttempts || !ordered):
			// v8.5.0 G5 配套：免测须足额尝试且跨足额时间窗口——同日密集失败不足以免测，
			// 窗口不足者落入 default 的 unverified（自动被门拦截，重新探测定桶）。
			// 终审 I-5：ordered=false 时仅尝试数门槛（旧口径无窗口要求）。
			out[nh] = bucketUnreachable
		case !ordered && a.channelBlk:
			out[nh] = bucketBlockedChannel
		default:
			out[nh] = bucketUnverified
		}
	}
	return out
}

// hostCoverageIssues v8.1.0：主机覆盖对账门（挂 s2/s4/s8 收口）。
// 可达即必测：alive_untested/unverified 台数>0 → 拦截并输出主机清单；
// 免测举证：unreachable 桶已按 ≥K 次跨时点证据判定，不足者降级 unverified 自动被拦。
// 主机全集 = 资产台账 in_scope 主机形态资产（单一事实源）；台数 < MinHostsForHostGate 时不生效
// （单/少主机项目由 C27/coverageGate 目标级兜底）。
func (o *Orchestrator) hostCoverageIssues(p *store.Project, stageID string) []string {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceHostCoverageGate }) {
		return nil
	}
	assets, err := o.store.ListAssets(p.ID)
	if err != nil || len(assets) == 0 {
		return nil
	}
	var hosts, outOfScope []string
	for _, a := range assets {
		if !isHostAsset(a) {
			continue
		}
		if a.EffectiveScope() == "in_scope" {
			hosts = append(hosts, strings.ToLower(strings.TrimSpace(a.Value)))
		} else {
			outOfScope = append(outOfScope, strings.ToLower(strings.TrimSpace(a.Value)))
		}
	}
	if len(hosts) < o.hostGateMinHosts() {
		return nil
	}
	cov, cerr := o.store.ListCoverage(p.ID)
	if cerr != nil || len(cov) == 0 {
		return nil // 全零覆盖由既有零产出门兜底
	}
	K := o.hostGateMinAttempts()
	// v8.5.0 终审 I-5：桶序/口径回退开关（默认 true=新口径）
	ordered := o.guardEnabled(func(g *config.GuardConfig) *bool { return g.HostGateOrderedBuckets })
	buckets := computeHostBuckets(cov, hosts, K, hostGateOpts{orderedBuckets: ordered})
	counts := map[string][]string{}
	for h, b := range buckets {
		counts[b] = append(counts[b], h)
	}
	for b := range counts {
		sort.Strings(counts[b])
	}

	// matched==0 防误拦：主机集合与覆盖语料完全不相交（台账未登记的边缘形态）→ 提示级
	matched := 0
	for _, b := range []string{bucketTested, bucketAliveUntested, bucketBlockedChannel, bucketUnreachable, bucketUnverified} {
		matched += len(counts[b])
	}
	if matched == 0 {
		o.log(p, stageID, fmt.Sprintf("⚠ v8.1.0 主机覆盖门零命中：%d 台 in_scope 主机的覆盖语料均未出现主机串——请在 update_coverage targets/notes 显式写「主机-实例映射」，否则主机对账门对本项目不生效", len(hosts)))
		return nil
	}

	var issues []string
	flag := func(bucket, action string) {
		hs := counts[bucket]
		if len(hs) == 0 {
			return
		}
		issues = append(issues, fmt.Sprintf(
			"v8.1.0 主机覆盖对账门（可达即必测）：%d 台 %s——%s。%s",
			len(hs), bucket, truncateText(strings.Join(hs, "、"), 900), action))
	}
	flag(bucketAliveUntested,
		"可达即必测：按 skills/t0-minimum-probe.md 补最小探针层（先画像后测试），或登记台账证据变更桶状态")
	flag(bucketUnverified,
		"从未被任何通道尝试——先探测定桶（存活→转 alive_untested 补测；连续无响应→按 observed_result 留痕累计 unreachable 证据）")
	flag(bucketBlockedChannel,
		"通道阻断临时桶：按 skills/channel-first.md 换通道重探（重探卡已建），复测结果更新桶状态")

	if len(outOfScope) > 0 {
		issues = append(issues, fmt.Sprintf(
			"v7.9.0 对账上下文：%d 台范围外/影子主机不在对账集（%s）——如需测试请先 record_asset 补授权登记",
			len(outOfScope), truncateText(strings.Join(outOfScope, "、"), 160)))
	}
	return issues
}

// hostGateMinHosts / hostGateMinAttempts v8.1.0 配置读取（GuardConfig 默认值）。
func (o *Orchestrator) hostGateMinHosts() int {
	if o.cfg != nil && o.cfg.Guard.HostGateMinHosts > 0 {
		return o.cfg.Guard.HostGateMinHosts
	}
	return 5
}

func (o *Orchestrator) hostGateMinAttempts() int {
	if o.cfg != nil && o.cfg.Guard.HostReachabilityMinAttempts > 0 {
		return o.cfg.Guard.HostReachabilityMinAttempts
	}
	return 2
}

// nfUPoolIssues v8.1.0 §一.3：S2 资产测绘类 nfU 池消费门——池条目登记后若从未被
// 消费/更新（仍 needs_follow_up 且 stage=s2），在 s4/s8 收口时拦截（登记簿≠队列）。
func (o *Orchestrator) nfUPoolIssues(p *store.Project, stageID string) []string {
	if stageID != "s4" && stageID != "s8" {
		return nil
	}
	cov, cerr := o.store.ListCoverage(p.ID)
	if cerr != nil {
		return nil
	}
	pool := []string{}
	for i := range cov {
		c := cov[i]
		if c.Stage == "s2" && c.Status == "needs_follow_up" &&
			store.CategoryForVulnClass(c.VulnClass) == "asset" &&
			(strings.Contains(c.Notes, "未测") || strings.Contains(c.Notes, "未取得指纹") || strings.Contains(c.Notes, "未覆盖")) {
			pool = append(pool, truncateText(strings.Join([]string{c.Endpoint, c.VulnClass}, " "), 90))
		}
	}
	if len(pool) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"v8.1.0 nfU 池消费门：%d 条 S2 资产测绘登记从未被消费（%s）——登记簿≠队列：在 S4 消费（存活复核→t0 补测→测试单元）或 update_coverage 更新条目消费状态后重新收口",
		len(pool), truncateText(strings.Join(pool, "；"), 300))}
}

var _ = config.FlagOrDefault // 保持 import 语义（guardEnabled 使用 config 包）

// hostBucketStatsBlock v8.1.0 §四：S8 引擎草稿的主机桶统计块（《覆盖边界》七桶契约的数据源）。
func (o *Orchestrator) hostBucketStatsBlock(p *store.Project) string {
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil || len(cov) == 0 {
		return ""
	}
	var hosts []string
	if assets, aerr := o.store.ListAssets(p.ID); aerr == nil {
		for _, a := range assets {
			if isHostAsset(a) && a.EffectiveScope() == "in_scope" {
				hosts = append(hosts, strings.ToLower(strings.TrimSpace(a.Value)))
			}
		}
	}
	if len(hosts) == 0 {
		return ""
	}
	buckets := computeHostBuckets(cov, hosts, o.hostGateMinAttempts())
	counts := map[string]int{}
	for _, b := range buckets {
		counts[b]++
	}
	order := []string{bucketTested, bucketAliveUntested, bucketUnverified, bucketBlockedChannel, bucketUnreachable, bucketOutOfScope, bucketInvalid}
	var b strings.Builder
	b.WriteString("## 主机覆盖七桶统计（v8.1.0 hostCoverageGate 引擎口径——数字禁手写）\n\n")
	b.WriteString(fmt.Sprintf("对账主机总数 %d\n\n", len(hosts)))
	for _, k := range order {
		if n := counts[k]; n > 0 {
			b.WriteString(fmt.Sprintf("- %s：%d\n", k, n))
		}
	}
	// v8.4.0 方案v2 §4.3：分层覆盖披露——tested 主机的 L0 五探针族覆盖账
	//（全留痕 X/Y；缺口主机清单指针交给 L0 门与类清单缺口块），广度/深度分层可见
	var testedHosts []string
	for h, bk := range buckets {
		if bk == bucketTested {
			testedHosts = append(testedHosts, h)
		}
	}
	sort.Strings(testedHosts)
	full, partial := 0, 0
	var partialHosts []string
	for _, h := range testedHosts {
		missing := 0
		for _, fam := range l0BaselineFamilies {
			if covered, _ := l0FamilyCovered(cov, h, fam); !covered {
				missing++
			}
		}
		if missing == 0 {
			full++
		} else {
			partial++
			partialHosts = append(partialHosts, fmt.Sprintf("%s 缺%d族", h, missing))
		}
	}
	if len(testedHosts) > 0 {
		b.WriteString(fmt.Sprintf("- L0 基线（五探针族）：全留痕 %d/%d tested", full, len(testedHosts)))
		if len(partialHosts) > 0 {
			b.WriteString("；缺口：" + truncateText(strings.Join(partialHosts, "、"), 200))
		}
		b.WriteString("\n")
	}
	// v8.4.0 方案v2 §4.3 分层账（复核 H4）：L2 类清单聚合
	if line := o.l2ClassStatsLine(p, cov); line != "" {
		b.WriteString(line)
	}
	return b.String()
}
