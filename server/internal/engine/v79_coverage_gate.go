package engine

// v7.9.0 G2 目标级全覆盖硬门（coverageGate）——docs/优化方案_多目标全覆盖与反幻觉能力总案 §一。
// 实证根因（多目标实战项目实测）：loop-core 深度纪律 #8「目标级轮转先于类级轮转」（v3.8.8）只有
// prompt 约束、无引擎校验——单一目标独占多数漏洞单元，多个可达目标仅有指纹级覆盖甚至零结论；
// CSRF/CORS/点击劫持/开放重定向等低成本类零单元到复盘才被发现。
// 本门把「每个 in-scope 目标 × 每个 T0 类 = 存在单元 或 显式 blocker 码」变成 S4/S8 收口的
// 确定性校验（与 s1/s2/s3 收口门同机制：complete_stage 前置门 + 反思 PASS 名单 + auto_close
// 路径共用）。单目标项目的类级覆盖由 C27/矩阵门兜底，本门仅在多目标项目生效（targets≥2）。
//
// blocker 码三态（与 coverage-contract v5.4 对齐）：
//   observed_result=channel_blocked（通道断）/ notes reason=roe_blocked（ROE 禁止）/
//   status=skipped + reason=invalid_target（目标无效，兼容旧数据关键词：未注册/无效目标/No match）。
// waf_blocked 单元本身算「存在单元」（该类已触达并被拦）——但 S4 通道升级卡会强制其换通道复测，
// 「未测≠安全」的定性由 skills/channel-first.md 承接，不在本门豁免或加罚。

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// mcgClass T0 必测类：名称 + 覆盖条目命中关键词（对 vuln_class/endpoint/param/notes/targets
// 小写化后子串匹配；宽匹配 = 少误拦，单条命中即视为该类已触达）。
type mcgClass struct {
	Name     string
	Keywords []string
}

// mcgT0Classes MCG T0 必测类清单（优化方案 §一 G2）：每目标 ≤20 发的最小探针层对应的类面。
// 四类无凭证判据（CORS/CSRF/点击劫持/开放重定向）关键词唯一；敏感文件/注入/XSS/CMS 管理面
// 用宽关键词对齐既有 vuln_class 命名习惯。
var mcgT0Classes = []mcgClass{
	{"敏感文件/备份泄露", []string{"信息泄露", ".env", "debug.log", ".git", "备份", "敏感文件", "敏感信息", "源码泄露"}},
	{"注入探针", []string{"注入"}},
	{"反射XSS探针", []string{"xss", "跨站脚本"}},
	{"未授权/CMS管理面", []string{"未授权访问", "门控", "管理面", "actuator", "wp-json", "jsonapi", "graphql", "xmlrpc", "插件版本", "自述面"}},
	{"CORS", []string{"cors", "跨源", "跨域"}},
	{"CSRF", []string{"csrf"}},
	{"点击劫持", []string{"点击劫持", "clickjacking", "xfo", "frame-ancestors", "framing"}},
	{"开放重定向", []string{"开放重定向", "open redirect", "open-redirect", "openredirect", "url跳转", "url 跳转"}},
}

// covEntryText 汇总条目可匹配语料（targets[] 优先——G1 写侧增强后多目标条目显式归属）。
func covEntryText(c *store.CoverageEntry) string {
	parts := []string{c.Endpoint, c.Param, c.VulnClass, c.Notes}
	if len(c.Targets) > 0 {
		parts = append(parts, strings.Join(c.Targets, "\x00"))
	}
	return strings.ToLower(strings.Join(parts, "\x00"))
}

// covEntryTargets 条目归属的目标集合（targets[] 显式声明优先；否则对 endpoint/notes/param
// 做词边界匹配——与 targetCoverageRecon 同族口径：原值+精确键双候选防 scheme 误拦，
// 词边界防 notexample.com 误命中 example.com）。
func covEntryTargets(c *store.CoverageEntry, targets []string) []string {
	if len(c.Targets) > 0 {
		return c.Targets
	}
	corpus := normCovText(c.Endpoint + "\x00" + c.Param + "\x00" + c.Notes)
	var out []string
	for _, t := range targets {
		nt := normCovText(t)
		if nt == "" {
			continue
		}
		cands := []string{nt}
		if ck := normCovText(canonicalTargetKey(t)); ck != "" && ck != nt {
			cands = append(cands, ck)
		}
		for _, cand := range cands {
			if wordBoundaryContains(corpus, cand) {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// entryMatchesClass 条目是否命中 MCG 类。v8.5.0 P1-8：显式 classes（P0-4 白名单值）精确
// 匹配优先——一条条目只顶它声明的类（L2 消灭：关键字匹配让一条含多关键词的条目顶多类）；
// 旧数据（无 classes）回退关键字匹配（deprecated 兼容路径——v8.5.0 起新写入已强制携带）。
func entryMatchesClass(c *store.CoverageEntry, cls mcgClass) bool {
	if len(c.Classes) > 0 {
		cn := normCovText(cls.Name)
		for _, dc := range c.Classes {
			if normCovText(dc) == cn {
				return true
			}
		}
		return false
	}
	text := strings.ToLower(c.Endpoint + "\x00" + c.Param + "\x00" + c.VulnClass + "\x00" + c.Notes)
	for _, kw := range cls.Keywords {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

// covTargetKey v8.5.0 G4：目标串的对账键——canonicalTargetKey 归一（剥 scheme/路径/尾点）。
// 显式 targets 常写裸主机而项目目标行带 scheme（或反之），原键归一会两侧不一致导致漏归因。
func covTargetKey(t string) string {
	if ck := normCovText(canonicalTargetKey(t)); ck != "" {
		return ck
	}
	return normCovText(t)
}

// entryInvalidTarget 旧数据兼容的「目标无效」判定（skipped + 未注册/无效目标/No match 留痕）。
func entryInvalidTarget(c *store.CoverageEntry) bool {
	if c.Status != "skipped" {
		return false
	}
	notes := strings.ToLower(c.Notes)
	return strings.Contains(notes, "reason=invalid_target") ||
		strings.Contains(notes, "未注册") || strings.Contains(notes, "无效目标") ||
		strings.Contains(notes, "no match") || strings.Contains(notes, "shadow_pending")
}

// coverageGateIssues v7.9.0 G2 + v8.5.0 G4：多目标项目 s4/s8 收口的目标级全覆盖校验。
// 返回拦截项（缺口矩阵 + 归因缺口硬拦截：归因目标数 < 半数即拦截，v8.5.0 G4——
// 终审 M-11 注释更正：matched==0 不再提示级放行）。预算占比 30% 上限为行为引导，只记日志+时间线不拦截
// （收口时深化已成事实，拦截不可自愈——引导发生在执行期 rerankSubtasks 与本门日志）。
func (o *Orchestrator) coverageGateIssues(p *store.Project, stageID string) []string {
	targets := splitProjectTargets(p)
	if len(targets) < 2 {
		return nil // 单目标项目类级覆盖由 C27/端点矩阵门兜底；本门管多目标目标级缺口
	}
	cov, cerr := o.store.ListCoverage(p.ID)
	if cerr != nil || len(cov) == 0 {
		return nil // 全零覆盖由既有零产出门兜底，避免重复拦截
	}
	invalidTargets := map[string]bool{}
	type hitKey struct{ target, class string }
	hits := map[hitKey]bool{}
	blockers := map[hitKey]string{}
	targetHitCount := map[string]int{} // 目标在语料中的出现次数（零命中判定）

	for i := range cov {
		c := cov[i]
		assigned := covEntryTargets(c, targets)
		for _, t := range assigned {
			nt := covTargetKey(t) // v8.5.0 G4：canonical 对账键（显式 targets 与项目目标行形态不一致时同键）
			targetHitCount[nt]++
		}
		// 无效目标判定（整目标豁免——授权面外的档案目标不参与 MCG）
		if entryInvalidTarget(c) {
			for _, t := range assigned {
				invalidTargets[covTargetKey(t)] = true
			}
		}
		for _, cls := range mcgT0Classes {
			if !entryMatchesClass(c, cls) {
				continue
			}
			for _, t := range assigned {
				k := hitKey{covTargetKey(t), cls.Name}
				hits[k] = true
				// blocker 码归档（同目标同类取最强留痕）
				if c.ObservedResult == "channel_blocked" {
					blockers[k] = "channel_blocked"
				} else if strings.Contains(strings.ToLower(c.Notes), "reason=roe_blocked") {
					blockers[k] = "roe_blocked"
				} else if entryInvalidTarget(c) {
					blockers[k] = "invalid_target"
				}
			}
		}
	}

	matchedTargets := 0
	missingAttribution := []string{}
	for _, t := range targets {
		if targetHitCount[covTargetKey(t)] > 0 {
			matchedTargets++
		} else {
			missingAttribution = append(missingAttribution, t)
		}
	}

	// 缺口矩阵：目标 × T0 类 无单元且无 blocker 码
	var issues []string
	// v8.5.0 G4（docs/优化方案_无凭证广度深度保障总案 §一 G4）：归因失败硬拦截——多目标项目
	// 归因目标数 < 半数时追加拦截项（旧口径 matched==0 提示级放行=L4 缺口：模型不写目标串即可
	// 绕过目标级校验）；缺口点名并给可执行修补指令。与 G2 缺口矩阵并存，不短路。
	if matchedTargets*2 < len(targets) {
		issues = append(issues, fmt.Sprintf(
			"v8.5.0 G4 归因缺口硬拦截：%d/%d 个目标的覆盖语料未出现目标串（缺归因：%s）——请在 update_coverage 的 targets 参数或 notes 显式写「目标-实例映射」（主机串形态，剥 scheme/路径/尾点），补齐归因后重新收口",
			matchedTargets, len(targets), truncateText(strings.Join(missingAttribution, "、"), 600)))
	}
	gaps := []string{}
	for _, t := range targets {
		nt := covTargetKey(t) // v8.5.0 G4：canonical 对账键（与归因/hits 同键）
		if nt == "" || invalidTargets[nt] {
			continue // 无效目标豁免（skipped+invalid 留痕在案）
		}
		if targetHitCount[nt] == 0 {
			continue // 零命中目标由 targetCoverageRecon 既有门拦截，此处不重复计数
		}
		for _, cls := range mcgT0Classes {
			if hits[hitKey{nt, cls.Name}] {
				continue
			}
			gaps = append(gaps, fmt.Sprintf("%s × %s", t, cls.Name))
		}
	}
	if len(gaps) > 0 {
		issues = append(issues, fmt.Sprintf(
			"v7.9.0 目标级覆盖门（G2）：%d 个「目标×T0类」组合既无覆盖单元也无 blocker 码（%s）——按 skills/t0-minimum-probe.md 补最小探针层（每目标 ≤20 发），或登记 blocker 码（observed_result=channel_blocked / notes reason=roe_blocked / skipped+reason=invalid_target）后再收口。waf_blocked 单元算已触达；未测≠安全，WAF 面按 skills/channel-first.md 换通道复测",
			len(gaps), truncateText(strings.Join(gaps, "、"), 260)))
	}

	// 预算分配器（行为引导，不拦截）：漏洞类单元单目标占比 >30% 且存在缺口 → 日志+时间线
	perTarget := map[string]int{}
	totalVuln := 0
	for i := range cov {
		c := cov[i]
		cat := c.Category
		if cat == "" {
			cat = store.CategoryForVulnClass(c.VulnClass)
		}
		if cat != "vuln" {
			continue
		}
		totalVuln++
		seen := map[string]bool{}
		for _, t := range covEntryTargets(c, targets) {
			nt := normCovText(t)
			if nt != "" && !seen[nt] {
				seen[nt] = true
				perTarget[nt]++
			}
		}
	}
	if totalVuln > 0 && len(gaps) > 0 {
		type kv struct {
			k string
			v int
		}
		var arr []kv
		for k, v := range perTarget {
			arr = append(arr, kv{k, v})
		}
		sort.Slice(arr, func(i, j int) bool { return arr[i].v > arr[j].v })
		if len(arr) > 0 && arr[0].v*10 > totalVuln*3 {
			msg := fmt.Sprintf("v7.9.0 预算分配器提示：%s 单目标占漏洞类单元 %d/%d（>30%%）且仍有 %d 个 T0 缺口——先补齐未达门槛目标再做深化（loop-core 深度纪律 #8 目标级轮转）",
				arr[0].k, arr[0].v, totalVuln, len(gaps))
			o.log(p, stageID, msg)
			_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
				Event: "v7.9.0 预算分配器提示", Detail: msg})
		}
	}
	return issues
}

// parseTargetsArg v7.9.0 G1：update_coverage targets 参数解析（数组或分隔符字符串）。
func parseTargetsArg(v any) []string {
	var out []string
	switch tv := v.(type) {
	case []any:
		for _, it := range tv {
			if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case string:
		for _, part := range strings.Split(tv, ",") {
			for _, p := range strings.FieldsFunc(part, func(r rune) bool { return r == '、' || r == ';' || r == '|' || r == '\n' }) {
				if strings.TrimSpace(p) != "" {
					out = append(out, strings.TrimSpace(p))
				}
			}
		}
	}
	return out
}

// parseClassesArg v8.5.0 G1/P0-4：classes 结构化类声明解析与校验（docs/优化方案_无凭证广度深度
// 保障总案 §一 G1）。规则：①提供的每个值必须在类清单白名单（归一化精确匹配，落库清单展示名）；
// ②未提供/空且 vuln_class 映射到 T0 类 → 拒收（必填约束，禁止 notes 关键词反推）；
// ③非 T0 映射类可选。回退开关 coverage_classes_v850=false 时仅解析不校验。
// 返回（classes，错误消息；空串=通过）。
func (o *Orchestrator) parseClassesArg(v any, vulnClass string) ([]string, string) {
	enabled := o.guardEnabled(func(g *config.GuardConfig) *bool { return g.ClassesV850 })
	var out []string
	if v != nil {
		var items []string
		switch tv := v.(type) {
		case []any:
			for _, it := range tv {
				if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
					items = append(items, s)
				}
			}
		case string:
			if strings.TrimSpace(tv) != "" {
				items = append(items, tv)
			}
		default:
			return nil, "错误: classes 必须为字符串数组（如 [\"CORS\",\"CSRF\"]）——v8.5.0 G1 结构化类声明"
		}
		for _, cs := range items {
			display := taxonomyHasClass(loadClassTaxonomy(), cs)
			if display == "" && enabled {
				return nil, fmt.Sprintf("错误: classes 白名单校验失败：%q 不在类清单（policies/class-taxonomy.json）——T0 类：%s。请改用白名单类名后重新提交本次 update_coverage", cs, strings.Join(taxonomyT0Names(loadClassTaxonomy()), "、"))
			}
			if display == "" {
				display = cs // 开关关闭：保留原值不校验
			}
			out = append(out, display)
		}
	}
	if len(out) == 0 && enabled {
		if t0 := taxonomyT0For(loadClassTaxonomy(), vulnClass); t0 != "" {
			return nil, fmt.Sprintf("错误: 漏洞类 %q 映射 T0 类 %q——update_coverage 必须显式携带 classes（该条目实际覆盖的类名，白名单值；禁止由 notes 关键词反推）。示例 classes:[%q]，或改为非 T0 映射类名后重新提交本次 update_coverage", vulnClass, t0, t0)
		}
	}
	// v8.5.0 终审 I-6：单条 classes 数量上限——多类声明使「一条顶多类」由隐式变显式，
	// 无上限时一条条目即可顶满目标×类矩阵（L2 等价后果）。上限 3：超限拆分多条
	// update_coverage 并分别给证据。
	if len(out) > 3 {
		return nil, fmt.Sprintf("错误: classes 单条上限 3 类（实为 %d：%s）——多类声明须拆分多条 update_coverage 并逐类给证据；蓄意单条顶满矩阵即 L2（一条顶多类）的等价形态", len(out), strings.Join(out, "、"))
	}
	return out, ""
}

// parseHypothesesArg v8.5.0 S4/P2-11：hypotheses 规范假设账解析与校验。
// 每条含 family（规范假设族名）/result（positive|negative|undetermined）/evidence_ref；
// 阴性假设必须携带证据文件指针——无证据的阴性不构成排除。返回（JSON 落库串，错误消息）。
func parseHypothesesArg(v any) (string, string) {
	if v == nil {
		return "", ""
	}
	list, ok := v.([]any)
	if !ok {
		return "", "错误: hypotheses 必须为对象数组（每条含 family/result/evidence_ref）——v8.5.0 S4 规范假设账"
	}
	out := []map[string]any{}
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			return "", "错误: hypotheses 每条必须为对象（family/result/evidence_ref）"
		}
		fam, _ := m["family"].(string)
		res, _ := m["result"].(string)
		if normCovText(fam) == "" {
			return "", "错误: hypotheses 每条必须携带 family（规范假设族名）"
		}
		rn := normCovText(res)
		if rn != "positive" && rn != "negative" && rn != "undetermined" {
			return "", "错误: hypotheses result 必须为 positive/negative/undetermined"
		}
		ev, _ := m["evidence_ref"].(string)
		if rn == "negative" && strings.TrimSpace(ev) == "" {
			return "", "错误: 阴性假设必须携带 evidence_ref（证据文件指针）——无证据的阴性不构成排除（v8.5.0 S4）"
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return "", ""
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", "错误: hypotheses 序列化失败"
	}
	return string(b), ""
}

// hostRe 主机形态 token 提取（H5 标识符白名单/主机对账门共用）——
// v8.1.0：TLD 族扩展为「常用 ccTLD + gTLD」策展清单（实证某台湾高校多目标项目2B404 .tw 目标全盲——
// hostRe 无 tw 族导致 162 主机全不匹配、主机门零命中）。新增 ccTLD 按目标地域追加。
var hostRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:gov\.mm|com\.mm|org\.mm|net\.mm|edu\.mm|com|net|org|mm|io|cn|ai|app|dev|edu\.tw|com\.tw|org\.tw|net\.tw|gov\.tw|tw|hk|jp|kr|sg|my|th|vn|de|uk|ru|fr|in|br|au|ca|nl|se|es|it|us|xyz|top|me|info|biz|co|cloud|online|site|eu|id|mx|tr|pl|club|shop|tech|wiki))\b`)

// firstHostIn 任意文本（endpoint/notes）中提取第一个主机形态 token（G1 targets 缺省兜底）。
func firstHostIn(text string) string {
	m := hostRe.FindString(text)
	if m == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(m, "."))
}

// hostBaseDomain 基域提取（与 store.NormCoverageEndpoint 解耦——白名单按基域族判定）。
func hostBaseDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, suf := range []string{".gov.mm", ".com.mm", ".org.mm", ".net.mm", ".edu.mm", ".edu.tw", ".com.tw", ".org.tw", ".net.tw", ".gov.tw"} {
		if strings.HasSuffix(h, suf) {
			parts := strings.Split(strings.TrimSuffix(h, suf), ".")
			return parts[len(parts)-1] + suf
		}
	}
	for _, suf := range []string{".com", ".net", ".org", ".mm", ".io", ".cn", ".ai", ".app", ".dev", ".tw", ".hk", ".jp", ".kr", ".sg", ".my", ".th", ".vn", ".de", ".uk", ".ru", ".fr", ".in", ".br", ".au", ".ca", ".nl", ".se", ".es", ".it", ".us"} {
		if strings.HasSuffix(h, suf) {
			parts := strings.Split(strings.TrimSuffix(h, suf), ".")
			return parts[len(parts)-1] + suf
		}
	}
	return h
}

// coverageStats v7.9.0 G1：引擎官方统计函数（coverage-contract v5.4 stats_contract 单一事实源）。
// 状态分布/category 分布/nfU 分解/漏洞类+持久化切片/分目标归因（targets[] 显式优先、
// endpoint 词边界兜底）——s8 引擎草稿消费；与 tools-extra/gen-selfcheck.py 离线核验同源对照。
// 一切报告/自检统计只承认本函数与 gen-selfcheck.py 输出（数字禁手写，H1 计数器源头）。
func (o *Orchestrator) coverageStats(p *store.Project) map[string]any {
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil {
		return nil
	}
	return computeCoverageStats(cov, splitProjectTargets(p))
}

// computeCoverageStats v7.9.0 G1：coverageStats 的纯函数核心（可注入条目做跨实现同源对照——
// 与 tools-extra/gen-selfcheck.py --generate 在真实台账上的数字必须一致）。
func computeCoverageStats(cov []*store.CoverageEntry, targets []string) map[string]any {
	status := map[string]int{}
	cat := map[string]int{}
	nfuCat := map[string]int{}
	perTarget := map[string]int{}
	perTargetVuln := map[string]int{}
	multi := 0
	vulnPersistTotal := 0
	for i := range cov {
		c := cov[i]
		status[c.Status]++
		category := c.Category
		if category == "" {
			category = store.CategoryForVulnClass(c.VulnClass)
		}
		cat[category]++
		if c.Status == "needs_follow_up" {
			nfuCat[category]++
		}
		if category == "vuln" || category == "persist" {
			vulnPersistTotal++
		}
		assigned := covEntryTargets(c, targets)
		if len(assigned) > 1 {
			multi++
		}
		seen := map[string]bool{}
		for _, t := range assigned {
			nt := normCovText(canonicalTargetKey(t))
			if nt == "" {
				nt = normCovText(t)
			}
			if nt == "" || seen[nt] {
				continue
			}
			seen[nt] = true
			perTarget[nt]++
			if category == "vuln" || category == "persist" {
				perTargetVuln[nt]++
			}
		}
	}
	// v8.6.0 G2/P1-9：失败归因分布——探索型/能力型/环境型三分类（needs_follow_up 万能桶的
	// 可诊断化；CVE-Bench 实证探索不足占失败 55-80%，先分开才能对症）
	failureAttribution := map[string]int{}
	for i := range cov {
		if cov[i].Status != "needs_follow_up" {
			continue
		}
		switch cov[i].ObservedResult {
		case "insufficient_exploration", "not_tested":
			// 空 observed 不计入（历史数据污染防护——终审前自查）：只有显式声明才归探索型
			failureAttribution["探索型"]++
		case "undetermined_timeout", "blocked_ratelimit":
			failureAttribution["能力型"]++
		case "channel_blocked":
			failureAttribution["环境型"]++
		}
	}
	return map[string]any{
		"entries": len(cov),
		"count_sum": func() int {
			n := 0
			for i := range cov {
				n += cov[i].Count
			}
			return n
		}(),
		"by_status":           status,
		"by_category":         cat,
		"nfu_by_category":     nfuCat,
		"nfu_total":           status["needs_follow_up"],
		"vuln_persist":        vulnPersistTotal,
		"by_target":           perTarget,
		"by_target_vuln":      perTargetVuln,
		"multi_target":        multi,
		"target_count":        len(targets),
		"failure_attribution": failureAttribution,
	}
}
