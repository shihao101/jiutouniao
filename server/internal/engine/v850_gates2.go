package engine

// v8.4.0 方案 v2 后批次确定性门与上下文注入（§2.2/§2.4/§2.6/§4.4 门；§2.3/§3.1/§3.4/§4.2 注入）。
// 全部为通用机制：占位符/路径/工单/兄弟项目/AI 资产/复测队列/通道池/主机类别均为引擎级口径，
// 不含任何项目专名。

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// ---- §2.2 交付物完成度门 ----

// deliverableUnfilledMarkers v8.4.0：未回填标记——s4b2 补测报告三占位符未回填实证
//（ENUM 结果/结论节空壳入档）。模板校验先行于模型自查。
var deliverableUnfilledMarkers = []string{"<!--", "TODO", "（待填）", "（待补）", "（待填写）", "TBD"}

// deliverableLintIssues v8.4.0（方案 v2 §2.2）：deliverables/*.md 完成度校验——
// ①未回填占位符/待填标记即拒收；②正文引用的 evidence/ 路径存在性核验。
func (o *Orchestrator) deliverableLintIssues(p *store.Project, stageID string) []string {
	if stageID != "s7" && stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceDeliverableLint }) {
		return nil
	}
	if o.cfg == nil {
		return nil // 极简测试环境无 DataDir，工作区扫描不生效
	}
	root := o.workspaceRoot(p.ID)
	delivDir := filepath.Join(root, "deliverables")
	entries, err := os.ReadDir(delivDir)
	if err != nil {
		return nil
	}
	var issues []string
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".md") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(delivDir, ent.Name()))
		if rerr != nil {
			continue
		}
		text := string(raw)
		reported := map[string]bool{}
		for _, mk := range deliverableUnfilledMarkers {
			if reported[mk] {
				continue
			}
			if i := strings.Index(text, mk); i >= 0 {
				reported[mk] = true
				line := text
				if j := strings.LastIndexByte(text[:i], '\n'); j >= 0 {
					line = text[j+1:]
				}
				if k := strings.IndexByte(line, '\n'); k >= 0 {
					line = line[:k]
				}
				issues = append(issues, fmt.Sprintf(
					"交付物完成度门（v8.4.0 §2.2）：deliverables/%s 含未回填标记 %q（该行：%s）——占位符必须回填实测结果或删除空壳节，禁止模板空壳入档", ent.Name(), mk, truncateText(strings.TrimSpace(line), 80)))
			}
		}
		for _, ref := range extractEvidenceRefs(text) {
			full := filepath.Join(root, filepath.FromSlash(ref))
			if _, serr := os.Stat(full); serr != nil {
				issues = append(issues, fmt.Sprintf(
					"交付物完成度门（v8.4.0 §2.2）：deliverables/%s 引用的 evidence 路径不存在——%s（核对路径或补齐产物）", ent.Name(), ref))
			}
		}
	}
	return issues
}

// extractEvidenceRefs 提取正文中 evidence/ 相对路径引用（去引号/反引号/右括号尾随）。
func extractEvidenceRefs(text string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '`' || r == '"' || r == '\'' || r == '|' || r == ')' || r == ']'
	}) {
		tok = strings.Trim(tok, "。，；：、！？")
		// 引用前缀容忍：token 可能带中文引导词（如「证据：evidence/x.json」）——取 evidence/ 起始段
		if i := strings.Index(tok, "evidence/"); i >= 0 {
			tok = tok[i:]
		}
		if strings.HasPrefix(tok, "evidence/") && len(tok) > len("evidence/") {
			out = append(out, tok)
		}
	}
	return out
}

// ---- §2.4 工单硬闭环 ----

// ticketClosureIssues v8.4.0（方案 v2 §2.4）：approved L2 工单必须有使用痕迹或作废申报——
// 使用痕迹=证据/时间线/资产引用工单 ID（scope-extension 批准登记资产即算）；作废申报=
// 时间线/证据含工单 ID 与「作废」。缺一即收口阻塞（引擎硬门，取代提示级清点）。
func (o *Orchestrator) ticketClosureIssues(p *store.Project, stageID string) []string {
	if stageID != "s7" && stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceTicketHardClosure }) {
		return nil
	}
	aps, err := o.store.ListApprovals(p.ID)
	if err != nil {
		return nil
	}
	var open []string
	for _, ap := range aps {
		if ap.Risk != "L2" || ap.Status != "approved" || ap.ID == "" {
			continue
		}
		if o.approvalHasTrace(p, ap) {
			continue
		}
		open = append(open, ap.ID)
	}
	if len(open) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"工单硬闭环（v8.4.0 §2.4）：%d 张已批准 L2 工单无使用痕迹且未作废申报（%s）——每张须有使用关联（证据/时间线引用工单号或 scope-extension 资产登记）或作废申报留痕，缺一不得收口（防「已批准未用且未申报」悬空）",
		len(open), truncateText(strings.Join(open, "、"), 200))}
}

func (o *Orchestrator) approvalHasTrace(p *store.Project, ap *store.Approval) bool {
	approvalID := ap.ID
	evs, _ := o.store.ListEvidence(p.ID)
	for _, e := range evs {
		if strings.Contains(e.Input, approvalID) || strings.Contains(e.Output, approvalID) {
			return true
		}
	}
	tls, _ := o.store.ListTimeline(p.ID)
	for _, t := range tls {
		if strings.Contains(t.Event, approvalID) || strings.Contains(t.Detail, approvalID) {
			return true
		}
	}
	// 复核 I4：scope-extension 批准登记资产按工单目标匹配——任一 scope-extension 资产
	// 不得整体洗白其它工单（实证修正：原实现全项目存在即放行）
	assets, _ := o.store.ListAssets(p.ID)
	targets := ap.Targets
	if len(targets) == 0 && ap.Target != "" {
		targets = []string{ap.Target}
	}
	tset := map[string]bool{}
	for _, t := range targets {
		tset[strings.ToLower(strings.TrimSpace(t))] = true
	}
	for _, a := range assets {
		if a.Source == "scope-extension-approval" && tset[strings.ToLower(strings.TrimSpace(a.Value))] {
			return true
		}
	}
	return false
}

// ---- §2.6 多项目交叉对账 ----

// multiSuffixSecondLevel v8.4.0（复核 I5）：二级多段后缀的二级段集合——
// .com.cn/.edu.cn/.co.uk/.com.au 类按三段归并，其余按末两段。
var multiSuffixSecondLevel = map[string]bool{
	"com": true, "net": true, "org": true, "gov": true, "edu": true, "ac": true, "co": true, "or": true,
}

var multiSuffixTLD = map[string]bool{
	"cn": true, "uk": true, "au": true, "za": true, "br": true, "jp": true, "kr": true,
	"tw": true, "hk": true, "sg": true, "in": true, "nz": true, "my": true, "th": true,
	"vn": true, "tr": true, "mx": true, "id": true, "ph": true, "ar": true, "cl": true,
	"pe": true, "mm": true, "ua": true, "eg": true, "pk": true, "ng": true, "ke": true,
	"sa": true, "ae": true, "il": true, "ru": true, "pl": true, "pt": true, "gr": true,
}

// registrableBase v8.4.0（复核 I5 重写）：通用可注册基域近似——多段后缀
//（.edu.cn/.com.tw/.co.uk 等：倒数第二段 ∈ 二级段集合 ∧ 尾段 ∈ ccTLD 集合）按三段归并，
// 其余按末两段；hostBaseDomain 的残缺后缀表不再消费（原实现对 .edu.cn 归并到 edu.cn，
// 跨客户误配对为兄弟项目）。
func registrableBase(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if i := strings.LastIndex(h, ":"); i >= 0 && isAllDigits(h[i+1:]) {
		h = h[:i]
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return ""
	}
	if len(parts) >= 3 && multiSuffixSecondLevel[parts[len(parts)-2]] && multiSuffixTLD[parts[len(parts)-1]] {
		return parts[len(parts)-3] + "." + parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// siblingProjectsSameRoot v8.4.0（方案 v2 §2.6）：同根域兄弟项目（目标基域相交）——
// 客户同域多任务并行时的互认事实源（实证：全域与聚焦任务同日并行，互不对账）。
func (o *Orchestrator) siblingProjectsSameRoot(p *store.Project) []*store.Project {
	roots := map[string]bool{}
	for _, t := range splitProjectTargets(p) {
		if b := registrableBase(canonicalTargetKey(t)); b != "" {
			roots[b] = true
		}
	}
	if len(roots) == 0 {
		return nil
	}
	ps, err := o.store.ListProjects()
	if err != nil {
		return nil
	}
	var out []*store.Project
	for _, q := range ps {
		if q.ID == p.ID || !q.Authorized {
			continue
		}
		for _, t := range splitProjectTargets(q) {
			if b := registrableBase(canonicalTargetKey(t)); b != "" && roots[b] {
				out = append(out, q)
				break
			}
		}
	}
	return out
}

// siblingReconIssues v8.4.0（方案 v2 §2.6）：同根域兄弟项目存在 findings 且本项目报告
// 无「交叉对账」呈现 → 拦截（报告风险画像完整性：兄弟项目发现须引用对账或注明另见）。
func (o *Orchestrator) siblingReconIssues(p *store.Project, stageID string) []string {
	if stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceSiblingRecon }) {
		return nil
	}
	siblings := o.siblingProjectsSameRoot(p)
	if len(siblings) == 0 {
		return nil
	}
	var sibFindings []string
	for _, q := range siblings {
		fs, _ := o.store.ListFindings(q.ID)
		for _, f := range fs {
			sibFindings = append(sibFindings, q.ID+" "+truncateText(f.Title, 40))
		}
	}
	if len(sibFindings) == 0 {
		return nil
	}
	raw, rerr := o.exec.ReadFile(p.ID, "report.md")
	if rerr != nil {
		return nil // 报告未产出由既有报告契约门兜底
	}
	if strings.Contains(normCovText(raw), "交叉对账") {
		return nil
	}
	return []string{fmt.Sprintf(
		"多项目交叉对账（v8.4.0 §2.6）：同根域兄弟项目存在 %d 条发现（%s）而 report.md 无「交叉对账」呈现——报告须设交叉对账节（引用兄弟项目发现或注明「另见」），禁止同客户并行项目风险画像互不认账",
		len(sibFindings), truncateText(strings.Join(sibFindings, "；"), 200))}
}

// ---- §4.4 specA A1 自动测绘门 ----

// aiAssetRe v8.4.0：AI 特征资产判定（类型/值/元数据关键词，通用形态）。
var aiAssetKeywords = []string{"llm", "n8n", "chatbot", "ai agent", "agent 平台", "智能体", "gpt", "模型", "智能", "ai平台", "ai 应用", "ai应用", "faceid", "语音", "视觉"}

func isAIAsset(a *store.Asset) bool {
	blob := strings.ToLower(a.Type + " " + a.Value + " " + a.Detail)
	for _, kw := range aiAssetKeywords {
		if strings.Contains(blob, kw) {
			return true
		}
	}
	return false
}

// specAA1Issues v8.4.0（方案 v2 §4.4）：范围内存在 AI 特征资产而 specA 阶段零覆盖单元 →
// 拦截——A1 测绘（路径探针+指纹+webhook 输入位枚举）为强制最低动作，测绘结果决定 A2-A14
// 是否豁免（实证：专项整体挂起导致 n8n 编排面零探测，而测绘成本仅数十请求）。
func (o *Orchestrator) specAA1Issues(p *store.Project, stageID string) []string {
	if stageID != "specA" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceSpecAA1Probe }) {
		return nil
	}
	assets, err := o.store.ListAssets(p.ID)
	if err != nil {
		return nil
	}
	aiCount := 0
	for _, a := range assets {
		if a.EffectiveScope() == "in_scope" && isAIAsset(a) {
			aiCount++
		}
	}
	if aiCount == 0 {
		return nil
	}
	cov, _ := o.store.ListCoverage(p.ID)
	specACov := 0
	for i := range cov {
		if cov[i].Stage == "specA" {
			specACov++
		}
	}
	if specACov > 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"specA A1 自动测绘门（v8.4.0 §4.4）：范围内 %d 项 AI 特征资产而 specA 阶段零覆盖单元——A1 测绘强制：LLM/Agent 路径探针+组件指纹+webhook 输入位枚举并 update_coverage 留痕（实测形态证伪亦可豁免 A2-A14，前提不成立豁免须附证据），禁止专项整体挂起不测绘",
		aiCount)}
}

// ---- §3.4 复测卡队列注入 / §3.1 通道池注入 / §4.2 主机类别提醒 / §2.3 统计漂移 ----

// retestQueueNote v8.4.0（方案 v2 §3.4）：pending/deferred 复测卡队列呈现（含启动条件与
// 就绪资产）——条件窗口出现时模型与操作者可即时续接，替代「就绪待窗口」无人触发。
func (o *Orchestrator) retestQueueNote(p *store.Project) string {
	vts, err := o.store.ListVTs(p.ID)
	if err != nil {
		return ""
	}
	var lines []string
	for _, vt := range vts {
		if vt.Status != "pending" && vt.Status != "deferred" && vt.Status != "ready" {
			continue
		}
		lines = append(lines, fmt.Sprintf("- %s %s｜启动条件：%s｜就绪资产：%s",
			vt.ID, truncateText(vt.Title, 40), truncateText(vt.StartConditions, 50), truncateText(vt.ReadyAssets, 50)))
		if len(lines) >= 5 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n### 复测卡队列（v8.4.0 §3.4：pending/deferred/ready 待窗口卡——启动条件命中即续接执行）\n" + strings.Join(lines, "\n") + "\n"
}

// channelPoolNote v8.4.0（方案 v2 §3.1）：备用出口池注入——配置 channel_pool + 数据目录
// exit-pool.json（Web 出口池管理同源），S1.5 通道路由表的引擎侧数据支撑。
func (o *Orchestrator) channelPoolNote(p *store.Project) string {
	var exits []string
	if o.cfg != nil {
		exits = append(exits, o.cfg.Engine.ChannelPool...)
	}
	if o.cfg != nil && o.cfg.DataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(o.cfg.DataDir, "exit-pool.json")); err == nil {
			var pool struct {
				Exits []string `json:"exits"`
			}
			if json.Unmarshal(raw, &pool) == nil {
				exits = append(exits, pool.Exits...)
			}
		}
	}
	exits = dedupeStrings(exits)
	if len(exits) == 0 {
		return ""
	}
	return fmt.Sprintf("\n### 通道池（v8.4.0 §3.1：备用出口池——channel_blocked 时按序换道重试后再落 needs_follow_up）\n- %s\n", strings.Join(exits, "\n- "))
}



// hostClassAdvisory v8.4.0（方案 v2 §4.2）：主机类别标注提醒（提示级）——in_scope 主机
// 资产 metadata.class 缺失清单；类清单=按形态的最低测试集（SPA/CMS/SSO/LMS/DevOps/静态）。
func (o *Orchestrator) hostClassAdvisory(p *store.Project) string {
	assets, err := o.store.ListAssets(p.ID)
	if err != nil {
		return ""
	}
	var unclassified []string
	for _, a := range assets {
		v := strings.ToLower(strings.TrimSpace(a.Value))
		// 提醒口径放宽：域名/IP/host 形态均计（hostRe TLD 表不含保留 TLD 与新 gTLD，
		// 提示级清单宁多勿漏——含点非 IP 即提醒）
		hostLike := strings.Contains(v, ".") && net.ParseIP(v) == nil
		if (!isHostAsset(a) && !hostLike) || a.EffectiveScope() != "in_scope" {
			continue
		}
		if a.Metadata == nil || strings.TrimSpace(a.Metadata["class"]) == "" {
			unclassified = append(unclassified, v)
		}
	}
	if len(unclassified) == 0 {
		return ""
	}
	sort.Strings(unclassified)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n### 主机类别标注提醒（v8.4.0 §4.2：按类清单执行最低测试集——record_asset/update_asset metadata.class 标注）\n- 未标注 %d 台：%s\n", len(unclassified), truncateText(strings.Join(unclassified, "、"), 200)))
	b.WriteString(o.hostClassGapNote(p)) // 类清单缺口披露（已标注主机按类别最低测试集对账）
	return b.String()
}

// statsDriftNote v8.4.0（方案 v2 §2.3）：关键数字统计口径注记——统计时点 + S8 收口后新增
// 覆盖单元计数（post_closure）：报告引用收口时点快照与实时统计的漂移显式化
//（实测 57 vs 58 单元口径漂移）。
func (o *Orchestrator) statsDriftNote(p *store.Project) string {
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil {
		return ""
	}
	pc := 0
	for i := range cov {
		if cov[i].PostClosure {
			pc++
		}
	}
	return fmt.Sprintf("- 统计时点: %s（coverage 单元 %d，其中收口后新增单元 %d——报告引用收口时点快照处须注明口径）",
		time.Now().UTC().Format(time.RFC3339), len(cov), pc)
}

// ---- §3.2 作业结果校验 / §3.3 封禁信号 ----

// outputFlagRe v8.4.0（方案 v2 §3.2）：产出型作业的 -o/--output 落盘参数提取。
var outputFlagRe = regexp.MustCompile(`(?:^|\s)-(?:o|--output(?:-file)?)\s*=?\s*("[^"]+"|\S+)`)

// asyncJobOutputValid v8.4.0（方案 v2 §3.2）：finished 作业产物校验——命令含 -o 落盘参数时
// 产物文件必须存在且非空（实测 ffuf 作业被杀后 finished 伪装成功、log 仅词表回显）。
func (o *Orchestrator) asyncJobOutputValid(p *store.Project, command string) bool {
	if o.cfg == nil {
		return true // 极简测试环境无工作区，产物校验不生效
	}
	m := outputFlagRe.FindStringSubmatch(command)
	if m == nil {
		return true // 无落盘参数：不校验产物
	}
	path := strings.Trim(m[1], `"'`)
	// 复核 M9：/dev/null 类有意丢弃目标是合法形态，不判假成功
	if path == "/dev/null" {
		return true
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(o.workspaceRoot(p.ID), path)
	}
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}

// banSignalRe v8.4.0（方案 v2 §3.3）：目标侧封禁/限速信号形态（通用特征，非项目专名）。
var banSignalRe = regexp.MustCompile(`(?i)429 too many requests|too many requests|请求过于频繁|访问过于频繁|ip (?:has been )?(?:banned|blocked)|您的?ip(?:地址)?(?:已被?|已经被?)?(?:封|禁)|access denied|rate limit(?:ed| exceeded)?|请稍后重试|verifying you are a human|just a moment|checking your browser`)

// banSignalDetected 批量/命令输出命中封禁信号形态。
func banSignalDetected(out string) bool {
	return banSignalRe.MatchString(out)
}

// ---- §4.5 修复验证复测卡断言脚本门 ----

// retestAssertionIssues v8.4.0（方案 v2 §4.5）：修复验证类复测卡（pending/deferred 且标题
// 含「修复」）必须附就绪断言脚本——ReadyAssets 声明或工作区 poc/ 下含 VT 编号引用的脚本，
// 客户修复上线通知后一键回归（替代「pending 等通知」悬空）。
func (o *Orchestrator) retestAssertionIssues(p *store.Project, stageID string) []string {
	if stageID != "s7" && stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceRetestAssertion }) {
		return nil
	}
	vts, err := o.store.ListVTs(p.ID)
	if err != nil {
		return nil
	}
	var issues []string
	for _, vt := range vts {
		if vt.Status != "pending" && vt.Status != "deferred" {
			continue
		}
		if !strings.Contains(vt.Title, "修复") {
			continue
		}
		if strings.TrimSpace(vt.ReadyAssets) != "" && strings.Contains(strings.ToLower(vt.ReadyAssets), "poc/") {
			continue
		}
		if o.workspaceHasRetestScript(p, vt.ID) {
			continue
		}
		issues = append(issues, fmt.Sprintf(
			"复测卡断言脚本门（v8.4.0 §4.5）：修复验证类复测卡 %s %s 无就绪断言脚本——须交付 poc/retest-*.sh（引用 VT 编号，只读探针形态：修复验证点 1-3 请求），客户修复通知后一键回归",
			vt.ID, truncateText(vt.Title, 40)))
	}
	return issues
}

func (o *Orchestrator) workspaceHasRetestScript(p *store.Project, vtID string) bool {
	if o.cfg == nil {
		return false
	}
	pocDir := filepath.Join(o.workspaceRoot(p.ID), "poc")
	entries, err := os.ReadDir(pocDir)
	if err != nil {
		return false
	}
	lid := strings.ToLower(vtID)
	if lid == "" {
		return false // 复核 M7：空 VT ID 不得被任意 poc 文件满足（fail-closed）
	}
	for _, ent := range entries {
		name := strings.ToLower(ent.Name())
		if !ent.IsDir() && strings.Contains(name, lid) {
			if raw, rerr := os.ReadFile(filepath.Join(pocDir, ent.Name())); rerr == nil && strings.Contains(strings.ToLower(string(raw)), lid) {
				return true
			}
		}
	}
	return false
}


// siblingCoverageNote v8.4.0（方案 v2 §2.6 方向①，复核 H2）：我方 needs_follow_up 单元
// 与同根域兄弟项目覆盖单元按 归一化endpoint+param+漏洞类 对账——命中兄弟终态单元即标注
// 「已由兄弟项目覆盖」，移交项不再与兄弟项目已测面互相成为盲区（实测：聚焦任务 141 条
// shadow 线索与全域项目已测 oauth/aiqc/n8n 面互不对账）。
func (o *Orchestrator) siblingCoverageNote(p *store.Project) string {
	siblings := o.siblingProjectsSameRoot(p)
	if len(siblings) == 0 {
		return ""
	}
	mine, err := o.store.ListCoverage(p.ID)
	if err != nil {
		return ""
	}
	type covKey struct{ ep, param, vc string }
	sibTerm := map[covKey]string{} // 兄弟项目终态单元 → 项目 ID
	for _, q := range siblings {
		cs, _ := o.store.ListCoverage(q.ID)
		for i := range cs {
			if cs[i].Status == "vulnerable" || cs[i].Status == "no_issue_found" || cs[i].Status == "ruled_out" || cs[i].Status == "waf_blocked" {
				k := covKey{normCovText(cs[i].Endpoint), normCovText(cs[i].Param), normCovText(cs[i].VulnClass)}
				if _, dup := sibTerm[k]; !dup {
					sibTerm[k] = q.ID
				}
			}
		}
	}
	var lines []string
	seen := map[string]bool{}
	for i := range mine {
		if mine[i].Status != "needs_follow_up" {
			continue
		}
		k := covKey{normCovText(mine[i].Endpoint), normCovText(mine[i].Param), normCovText(mine[i].VulnClass)}
		if qid, hit := sibTerm[k]; hit {
			line := truncateText(mine[i].Endpoint+" ("+mine[i].VulnClass+")", 80) + " → 已由兄弟项目 " + qid + " 覆盖（终态留痕）"
			if !seen[line] {
				seen[line] = true
				lines = append(lines, "- "+line)
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n### 兄弟项目覆盖对账（v8.4.0 §2.6 方向①：我方未测移交项与兄弟项目已测面对账——对账项须在待续清单引用兄弟结论或注明另测理由）\n" + strings.Join(lines, "\n") + "\n"
}

// l0BaselineContextNote v8.4.0（方案 v2 §4.1，复核 H5）：L0 舰队基线要求的上下文前置——
// s2/s4 阶段让模型按五探针族主动留痕，而非收口被门拦截后被动补探。
func (o *Orchestrator) l0BaselineContextNote(p *store.Project) string {
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil {
		return ""
	}
	assets, _ := o.store.ListAssetsCached(p.ID)
	var hosts []string
	for _, a := range assets {
		if isHostAsset(a) && a.EffectiveScope() == "in_scope" {
			hosts = append(hosts, strings.ToLower(strings.TrimSpace(a.Value)))
		}
	}
	if len(hosts) == 0 {
		return ""
	}
	full, tested := 0, 0
	buckets := computeHostBuckets(cov, hosts, o.hostGateMinAttempts())
	for h, bk := range buckets {
		if bk != bucketTested {
			continue
		}
		tested++
		all := true
		for _, fam := range l0BaselineFamilies {
			if covered, _ := l0FamilyCovered(cov, h, fam); !covered {
				all = false
				break
			}
		}
		if all {
			full++
		}
	}
	return fmt.Sprintf("\n### L0 舰队基线要求（v8.4.0 §4.1：每台 200 存活主机五探针族逐族 update_coverage 留痕——JS bundle 与 source map / 敏感路径簇 / 管理面与默认入口 / 安全响应头与会话属性 / 方法位与目录列举）\n- 当前：tested %d 台中全族留痕 %d\n", tested, full)
}
