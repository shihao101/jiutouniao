package engine

// v7.9.0 元校验与引擎草稿族——docs/优化方案_多目标全覆盖与反幻觉能力总案 §二/§三/§四。
//
// H5 标识符白门（identifierWhitelistIssues）：实证 firefox.cbm（应 forex.cbm）——域名级
// typo 在报告里即错误情报。基域已授权但完整主机未登记 → 拦截（核对拼写或补登记资产）。
// 纯域外第三方主机（github.com 等）不属授权基域族，不误伤。
//
// R1/R2/R3 引擎草稿（s8EngineDrafts）：primitive 矩阵/attack-graph 骨架 + 解锁项与扩权
// 工单——台账数据的可读投影（v7.7.0 P3 同款「引擎生成·数字禁手写」模式），头部标注后
// 模型复核补充；S8 报告消费。
//
// S5/R4 资产指纹钩子（assetFingerprintHook）：record_asset 落版本指纹 → CVE 对照任务卡；
// 无自述面目标 → 五轨深挖任务卡（loop-core #10 从 prompt 纪律变引擎触发）。
//
// S4 通道升级卡（channelEscalationCard）：channel_blocked/blocked_waf 登记即建卡——
// 禁止通道失败静默挂 needs_follow_up 等 S7（某 21 目标项目 2026-11：某银行族 S2 发现 S7 才复测）。

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// versionFingerprintRe 版本指纹形态：v1.2 / 1.2.3 / version=10 等（S5 CVE 对照任务触发）。
var versionFingerprintRe = regexp.MustCompile(`(?i)(?:\bv?\d+\.\d+(?:\.\d+)*\b|version[\s:=]*\d+(?:\.\d+)*)`)

// execReady v7.9.0：exec 通道可用性（测试环境/降级环境 o.exec 可为 nil——guardEnabled 同款防御）。
func (o *Orchestrator) execReady() bool { return o != nil && o.exec != nil }

// knownHostSet 项目已知主机全集：目标根域 + 资产台账值 + 覆盖条目 endpoint/notes 内主机。
func (o *Orchestrator) knownHostSet(p *store.Project) map[string]bool {
	known := map[string]bool{}
	add := func(s string) {
		for _, m := range hostRe.FindAllString(s, -1) {
			known[strings.ToLower(strings.TrimSuffix(m, "."))] = true
		}
	}
	add(p.Target)
	if assets, err := o.store.ListAssets(p.ID); err == nil {
		for _, a := range assets {
			add(a.Value + "\x00" + a.Detail)
		}
	}
	if cov, err := o.store.ListCoverage(p.ID); err == nil {
		for _, c := range cov {
			add(c.Endpoint + "\x00" + c.Param + "\x00" + c.Notes)
		}
	}
	// 基域本身也算已知（报告提根域合法）
	for h := range known {
		known[hostBaseDomain(h)] = true
	}
	return known
}

// identifierWhitelistIssues v7.9.0 H5：report.md 内基域已授权但主机未登记 → 拦截项。
func (o *Orchestrator) identifierWhitelistIssues(p *store.Project) []string {
	if !o.execReady() {
		return nil
	}
	raw, rerr := o.exec.ReadFile(p.ID, "report.md")
	if rerr != nil || strings.TrimSpace(raw) == "" {
		raw, rerr = o.exec.ReadFile(p.ID, "deliverables/report.md")
		if rerr != nil || strings.TrimSpace(raw) == "" {
			return nil // 无报告不校验（报告契约守卫另有门）
		}
	}
	known := o.knownHostSet(p)
	var issues []string
	seen := map[string]bool{}
	for _, m := range hostRe.FindAllString(raw, -1) {
		host := strings.ToLower(strings.TrimSuffix(m, "."))
		if known[host] || seen[host] {
			continue
		}
		seen[host] = true
		base := hostBaseDomain(host)
		if known[base] {
			issues = append(issues, fmt.Sprintf(
				"v7.9.0 标识符白门（H5）：报告出现基域已授权但未登记的主机「%s」——疑似 typo（实证 firefox.cbm 形态）或未测绘子域：核对拼写（对照资产台账/覆盖矩阵），确为目标则先 record_asset 补登记再收口", host))
		}
	}
	return issues
}

// s8EngineDrafts v7.9.0 R1/R2/R3：s8 收口前引擎生成两份草稿（幂等，台账重放）。
func (o *Orchestrator) s8EngineDrafts(p *store.Project) {
	if !o.execReady() {
		return
	}
	findings, _ := o.store.ListFindings(p.ID)
	cov, _ := o.store.ListCoverage(p.ID)

	// ---- R1 primitive 矩阵 + attack-graph 骨架 ----
	var b strings.Builder
	b.WriteString("# attack-graph 引擎重生成草稿（v7.9.0 R1 引入 · v8.1.0 续用——数字禁手写，模型复核补充归因）\n\n")
	b.WriteString("> 数据源：findings.primitives + coverage（category=vuln/persist，含关闭判据）。本文件为引擎台账投影；deliverables/attack-graph.md 人工版以此对齐。\n\n")
	// v7.9.0 G1：coverageStats 引擎官方统计块（stats_contract 单一事实源，报告引用以此为准）
	if stats := o.coverageStats(p); stats != nil {
		if sj, serr := json.MarshalIndent(stats, "", "  "); serr == nil {
			b.WriteString("## 台账统计（coverageStats 引擎口径）\n\n```json\n" + string(sj) + "\n```\n\n")
		}
	}
	// v8.5.0 终审 I-4：coverageCells 格子统计块——格子账本读侧接线（G1「报告与自检只承认
	// 该函数输出」），数字禁手写延续；回退开关 cells_v60=false 时省略
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.CellsV60 }) {
		cov, _ := o.store.ListCoverage(p.ID)
		if cells := computeCoverageCells(cov, splitProjectTargets(p)); cells["cell_total"].(int) > 0 {
			if cj, cerr := json.MarshalIndent(cells, "", "  "); cerr == nil {
				b.WriteString("## 格子统计（coverageCells 引擎口径 v8.5.0）\n\n```json\n" + string(cj) + "\n```\n\n")
			}
		}
	}
	if hb := o.hostBucketStatsBlock(p); hb != "" {
		b.WriteString(hb + "\n")
	}
	// v8.5.0 R3/P3-15：到达梯级统计块——按目标给最高到达梯级与分布（替代类覆盖百分比的
	// 深度可读口径；数字引擎生成禁手写）
	if lb := o.ladderStatsBlock(p); lb != "" {
		b.WriteString(lb + "\n")
	}
	// v8.6.0 S3/P3-17：工具产出密度行（evidence/工具调用；低密度分支入教训库 tool_selection 类）
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.TdiV860 }) {
		if td := o.toolDensityLine(p); td != "" {
			b.WriteString(td + "\n")
		}
	}
	// v8.6.0 终审 F8(v)：链四态消费——项目级原语投影 + ClassifyChainStatus（实时重算不冻结）
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.TdiV860 }) {
		present := map[string]bool{}
		for _, f := range findings {
			for _, pr := range f.Primitives {
				present[strings.ToUpper(pr)] = true
			}
		}
		if len(present) > 0 {
			b.WriteString(fmt.Sprintf("- 攻击链四态：%s（原语投影 %d/6——closed 需端到端证据由 finding verified 维度另行约束）\n", ClassifyChainStatus(present), len(present)))
		}
	}
	// v8.6.0 G3/P3-18：决策复盘章（decisions.json 决策分布——TDI 权重调优输入）
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.TdiV860 }) {
		if dr := o.decisionRetrospectBlock(p); dr != "" {
			b.WriteString(dr + "\n")
		}
	}
	b.WriteString("| 发现 | 目标 | 原语 | 置信度 | impact_rank | 链路地位 |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	primitiveSeen := map[string]bool{}
	identityEdge := false
	for _, f := range findings {
		prims := f.Primitives
		if len(prims) == 0 {
			prims = inferPrimitives(f.Title + f.Detail)
		}
		for _, pr := range prims {
			primitiveSeen[pr] = true
		}
		role := "已达成面"
		if len(prims) == 0 {
			role = "信息面前置"
		}
		tgt := f.TargetRef
		if tgt == "" {
			tgt = "全局"
		}
		primStr := "—"
		if len(prims) > 0 {
			primStr = strings.Join(prims, "/")
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %d | %s |\n",
			truncateText(f.Title, 46), truncateText(tgt, 24),
			primStr, f.Confidence, f.ImpactRank, role))
		if strings.Contains(f.Title+f.Detail, "display_name") || strings.Contains(f.Title+f.Detail, "用户枚举") {
			identityEdge = true
		}
	}
	// 关闭判据行（ruled_out 的 RCE 前置）
	closedPaths := []string{}
	for _, c := range cov {
		if c.Status == "ruled_out" && strings.Contains(c.VulnClass, "RCE") {
			closedPaths = append(closedPaths, truncateText(c.VulnClass+" @ "+c.Endpoint, 80))
		}
	}
	b.WriteString("\n## 已关闭路径（ruled_out RCE 前置，硬判据留证）\n\n")
	if len(closedPaths) == 0 {
		b.WriteString("- （无 ruled_out RCE 前置条目）\n")
	} else {
		for _, cp := range closedPaths {
			b.WriteString("- " + cp + "\n")
		}
	}
	b.WriteString("\n## 原语覆盖\n\n")
	if len(primitiveSeen) == 0 {
		b.WriteString("- 六原语（EXEC/WRITE/SSRF/SQLI/CRED/AUTHZ）全部缺失——剩余路径必须经「一个账号」或「一个 SSRF 原语」（解锁项见工单）\n")
	} else {
		for _, pr := range []string{"EXEC", "WRITE", "SSRF", "SQLI", "CRED", "AUTHZ"} {
			state := "✗ 缺失"
			if primitiveSeen[pr] {
				state = "✓ 有发现标注"
			}
			b.WriteString(fmt.Sprintf("- %s：%s\n", pr, state))
		}
	}
	if identityEdge {
		b.WriteString("\n**🔑 解锁边=身份**：存在账号枚举+登录面可达的发现——唯一可解锁项，见《s8-解锁项与扩权工单》。\n")
	}
	if _, werr := o.exec.WriteFile(p.ID, "deliverables/attack-graph.engine.md", b.String()); werr == nil {
		_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "s8",
			Event: "v7.9.0 R1 引擎草稿", Detail: "attack-graph.engine.md 已按 findings+coverage 重生成（模型复核补充归因后合并 attack-graph.md）"})
	}

	// ---- R2/R3 解锁项与扩权工单 ----
	var t strings.Builder
	t.WriteString("# 解锁项与扩权工单（v7.9.0 R2/R3 引擎生成——数字禁手写，模型复核补充）\n\n")
	t.WriteString("> 三类工单：身份解锁（R2）/ shadow 域补授权（R3）/ 通道恢复复测（S4）。全部为建议动作，不改变任何发现定级。\n\n")
	// R2 身份解锁
	t.WriteString("## ① 身份解锁（一个授权测试账号解锁：IDOR/存储XSS/业务逻辑/密码重置等 S0 不可测类）\n\n")
	idRows := 0
	for _, f := range findings {
		ft := f.Title + f.Detail
		if strings.Contains(ft, "display_name") || strings.Contains(ft, "账号列表") ||
			strings.Contains(ft, "用户枚举") || strings.Contains(ft, "user--user") {
			t.WriteString(fmt.Sprintf("- %s（%s）——含可定向的账号面；建议向客户索取只读测试账号并在 ROE 内续测\n",
				truncateText(f.Title, 60), f.ID))
			idRows++
		}
	}
	if idRows == 0 {
		t.WriteString("- （台账内无账号枚举/登录面可达发现）\n")
	}
	// R3 shadow 域
	t.WriteString("\n## ② shadow 域补授权（攻击路径必经但 ROE 禁入——补授权后转 in_scope 复测）\n\n")
	shRows := 0
	if assets, err := o.store.ListAssets(p.ID); err == nil {
		for _, a := range assets {
			if a.EffectiveScope() == "shadow_pending" {
				t.WriteString(fmt.Sprintf("- %s（stage %s，%s）——建议纳入授权清单扩展\n",
					truncateText(a.Value, 60), a.Stage, truncateText(a.Detail, 60)))
				shRows++
			}
		}
	}
	if shRows == 0 {
		t.WriteString("- （台账内无 shadow_pending 资产）\n")
	}
	// S4 通道恢复
	t.WriteString("\n## ③ 通道恢复复测（channel_blocked/blocked_waf 目标——按 skills/channel-first.md 换通道）\n\n")
	chRows := 0
	seenT := map[string]bool{}
	for _, c := range cov {
		if c.ObservedResult == "channel_blocked" || c.ObservedResult == "blocked_waf" ||
			c.ObservedResult == "undetermined_timeout" {
			for _, h := range hostRe.FindAllString(c.Endpoint, 1) {
				if !seenT[h] {
					seenT[h] = true
					t.WriteString(fmt.Sprintf("- %s（%s：observed_result=%s）——通道路由表下一通道复测\n",
						h, truncateText(c.VulnClass, 30), c.ObservedResult))
					chRows++
				}
			}
		}
	}
	if chRows == 0 {
		t.WriteString("- （台账内无通道阻断条目）\n")
	}
	if _, werr := o.exec.WriteFile(p.ID, "deliverables/s8-解锁项与扩权工单.md", t.String()); werr == nil {
		_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "s8",
			Event: "v7.9.0 R2/R3 引擎草稿", Detail: fmt.Sprintf("s8-解锁项与扩权工单.md 已生成（身份边 %d 行 / shadow %d 行 / 通道 %d 行）", idRows, shRows, chRows)})
	}
}

// inferPrimitives R1 回退：无 primitives 标注的旧发现按标题/detail 关键词推断（离线工具同源）。
func inferPrimitives(text string) []string {
	lower := strings.ToLower(text)
	var out []string
	pairs := []struct {
		kw string
		pr string
	}{
		{"rce", "EXEC"}, {"命令执行", "EXEC"}, {"代码执行", "EXEC"},
		{"写", "WRITE"}, {"上传", "WRITE"}, {"refresh", "WRITE"},
		{"ssrf", "SSRF"}, {"回连", "SSRF"}, {"pingback", "SSRF"},
		{"注入", "SQLI"}, {"sqli", "SQLI"},
		{"凭据", "CRED"}, {"口令", "CRED"}, {"密码", "CRED"}, {"token", "CRED"},
		{"越权", "AUTHZ"}, {"idor", "AUTHZ"}, {"未授权", "AUTHZ"}, {"匿名", "AUTHZ"}, {"枚举", "AUTHZ"},
	}
	for _, p := range pairs {
		if strings.Contains(lower, p.kw) {
			out = append(out, p.pr)
		}
	}
	sort.Strings(out)
	return out
}

// assetFingerprintHook v7.9.0 S5/R4：record_asset 落库后钩子——
// ①版本指纹 → CVE 对照任务卡（cve-weaponization 从 prompt 纪律变引擎触发）；
// ②Web 类资产且工作区无 checklist.json → 五轨深挖任务卡（loop-core #10）。
// 返回追加到工具回执的提示行（仅首次，防抖按 目标值+钩子类型）。
func (o *Orchestrator) assetFingerprintHook(p *store.Project, stageID string, a *store.Asset) string {
	if !o.execReady() || o.guardEnabled(func(g *config.GuardConfig) *bool { return g.AssetFingerprintHook }) != true {
		return ""
	}
	if o.fpHookSeen == nil {
		o.fpHookSeen = map[string]bool{}
	}
	var hints []string
	// ① 版本指纹 → CVE 对照任务
	versionRe := versionFingerprintRe
	target := versionRe.FindString(a.Value + "\x00" + a.Detail + "\x00" + a.Metadata["version"])
	if target != "" && !o.fpHookSeen["cve:"+a.Value] {
		o.fpHookSeen["cve:"+a.Value] = true
		_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
			Event:  "v7.9.0 S5 CVE 对照任务卡",
			Detail: fmt.Sprintf("资产 %s 含版本指纹（%s）——load_skill cve-weaponization 离线检索，候选 CVE 逐条生成前置判据 update_coverage（CVE 编号以检索输出为准，禁止凭记忆）", truncateText(a.Value, 50), truncateText(target, 24))})
		hints = append(hints, "🧬 该资产含版本指纹——已建 CVE 对照任务卡：load_skill cve-weaponization 检索后逐条前置判据验证（S5/R4）")
	}
	// ② 无自述面目标 → 五轨任务卡
	if a.EffectiveScope() == "in_scope" && !o.fpHookSeen["5track:"+a.Value] {
		if _, rerr := o.exec.ReadFile(p.ID, "checklist.json"); rerr != nil {
			o.fpHookSeen["5track:"+a.Value] = true
			_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
				Event:  "v7.9.0 R4 五轨深挖任务卡",
				Detail: fmt.Sprintf("目标 %s 无自述面清单（checklist.json 缺失）——按 loop-core #10 五轨推进：①隐藏参数(arjun) ②响应差异 fuzz ③JS/源码承接 ④二阶/存储 ⑤逻辑滥用；收口校验五轨各有 ≥1 单元或明示前提缺失", truncateText(a.Value, 50))})
			hints = append(hints, "🛣 该目标无自述面清单——已建五轨深挖任务卡（隐藏参数/差异fuzz/JS承接/二阶存储/逻辑滥用，R4）")
		}
	}
	return strings.Join(hints, "；")
}

// channelEscalationCard v7.9.0 S4：通道/WAF 阻断单元首次登记时建升级卡（回执提示+时间线）。
func (o *Orchestrator) channelEscalationCard(p *store.Project, stageID string, entry *store.CoverageEntry) string {
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.ChannelEscalation }) != true {
		return ""
	}
	if entry.Count > 1 {
		return "" // 仅首次登记建卡
	}
	blocked := entry.ObservedResult == "channel_blocked" || entry.ObservedResult == "blocked_waf" ||
		entry.Status == "waf_blocked"
	if !blocked {
		return ""
	}
	_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
		Event: "v7.9.0 S4 通道升级卡",
		Detail: fmt.Sprintf("单元 %s[%s] %s（observed_result=%s）——按 skills/channel-first.md 通道路由表换通道复测：browser_login+channel-snapshot 快照复放 → exit-pool 备用出口 → HTTP/1.0、SNI/Host 变体；同一目标连续 2 个通道失败须上报指挥室，禁止静默挂 needs_follow_up 至 S7（某多目标项目 2026-11 某银行族形态）",
			truncateText(entry.Endpoint, 60), entry.VulnClass, entry.Status, entry.ObservedResult)})
	return "🪜 通道升级卡已建（v7.9.0 S4）：按 skills/channel-first.md 换通道复测（快照复放→备用出口→协议变体）；连续 2 通道失败即上报指挥室"
}
