package engine

// v8.7.0 阶段A 新增确定性门（docs/优化方案_提示词与技能库简化_三视角_v8.7.0 §一 G1）：
// 通道快照门（K1）/ 行为类分型门（K2）/ 移交四元组门——把 loop-core 中无引擎兜底的纪律
// 变成收口硬校验，门建成后方可在阶段 B 安全删除对应提示词。全部带三态 guard 开关。

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// channelSnapshotIssues G1.2（K1）：s2/s4/s5 存在 observed_result=channel_blocked 覆盖条目时，
// 判定「通道失效/被拦」前必须留 channel-snapshot 快照（或显式声明通道豁免走 HTTP 变体）。
// 实证依据：某项目 curl 通道对带态端点产生 302 假阴性，http_request 带态才可靠——通道误判即放弃是假阴性主因之一。
func (o *Orchestrator) channelSnapshotIssues(p *store.Project, stageID string) []string {
	if stageID != "s2" && stageID != "s4" && stageID != "s5" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.ChannelSnapshotGate }) {
		return nil
	}
	cov, _ := o.store.ListCoverage(p.ID)
	blocked := 0
	for _, c := range cov {
		if c.ObservedResult == "channel_blocked" {
			blocked++
		}
	}
	if blocked == 0 {
		return nil
	}
	if files, err := o.listWorkspaceFiles(p.ID, ""); err == nil {
		for _, f := range files {
			if strings.Contains(f.Path, "channel-snapshot") {
				return nil
			}
		}
	}
	if strings.Contains(o.deliverablesText(p.ID), "通道豁免") {
		return nil
	}
	return []string{fmt.Sprintf(
		"v8.7.0 通道快照门：存在 %d 条 observed_result=channel_blocked 覆盖条目但工作区无 channel-snapshot 快照——判定「通道失效/被拦」前必须先做快照重放：python3 /opt/tools/browser-kit/channel-snapshot.py --cdp http://127.0.0.1:<port> --out evidence/channel-snapshot-<ts>（触发点与步骤 load_skill channel-snapshot）；无浏览器通道时在交付物受限项节写明「通道豁免：无浏览器通道，走 HTTP 协议变体复测」后重新收口", blocked)}
}

// behaviorClassRe G1.3（K2）：behavior_class 判定行机械判据——六类或显式不适用。
var behaviorClassRe = regexp.MustCompile(`(?i)behavior[_ ]?class\s*[:：=]\s*(rate-limited|js-challenge-waf|closed-site|gateway-filter|appliance-mgmt|普通|not[_ ]applicable)`)

// handoverEntryRe G1.4：数字列表条目行形态（包级预编译，避免逐行重复编译）。
var handoverEntryRe = regexp.MustCompile(`^\d+[.、]`)

// behaviorClassIssues G1.3（K2）：s1 收口要求交付物含目标行为类判定行——命中对抗类即引导
// 第一轮载入对应 playbook，而非打到一半才发现有 WAF。豁免：not_applicable + 理由（纯 API 目标）。
func (o *Orchestrator) behaviorClassIssues(p *store.Project) []string {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.BehaviorClassGate }) {
		return nil
	}
	if behaviorClassRe.MatchString(o.deliverablesText(p.ID)) {
		return nil
	}
	return []string{"v8.7.0 行为类分型门：S1 交付物缺 behavior_class 判定行——对每个 in_scope 目标先判行为类（rate-limited / js-challenge-waf / closed-site / gateway-filter / appliance-mgmt / 普通）并写入《资产台账》或《范围边界表》（格式 behavior_class: <类> + 一句依据）；纯 API/无浏览器目标可写 behavior_class: not_applicable + 理由；命中对抗类立即 load_skill 对应 playbook"}
}

// handoverQuadIssues G1.4：s7 收口校验移交清单四要素（位置/指纹/建议清理命令/验证命令）——
// 「只登记移交」是唯一回收通道，四元组残缺=移交资产蒸发（此前仅反思门 LLM 问句软约束）。
// 文件级判定：任一含《需人工清理清单》或《待续清单》标题的交付物，须含四要素关键词或
// 显式不适用声明；清单为显式空集（空集/无/0 条声明）即过。
func (o *Orchestrator) handoverQuadIssues(p *store.Project) []string {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.HandoverQuadGate }) {
		return nil
	}
	quad := []string{"位置", "指纹", "建议清理命令", "验证命令"}
	alt := map[string][]string{"位置": {"路径", "location"}, "指纹": {"特征", "hash"}, "建议清理命令": {"清理命令", "清理建议"}, "验证命令": {"复核命令"}}
	files, err := o.listWorkspaceFiles(p.ID, "deliverables")
	if err != nil || len(files) == 0 {
		return nil
	}
	for _, f := range files {
		if !strings.Contains(f.Path, "清理") && !strings.Contains(f.Path, "待续") {
			continue
		}
		raw, rerr := o.exec.ReadFile(p.ID, f.Path)
		if rerr != nil || strings.TrimSpace(raw) == "" {
			continue
		}
		low := strings.ToLower(raw)
		if strings.Contains(low, "空集") || strings.Contains(low, "无待续") || strings.Contains(low, "0 条") || strings.Contains(low, "0条") {
			continue
		}
		// 逐条判定（最高优先）：表头/分隔/标题行外每个条目行须「齐四要素」或
		// 「不适用+理由」或「处置动词」；悬空条目点名拦截，全条目合规即过。
		dispositionSemantics := []string{"已补测", "已处置", "已复测", "已登记", "移交", "处置完成", "update_coverage", "record_vt", "dispositioned", "三选一"}
		entryOK, entryBad := 0, 0
		quadTableHeader := strings.Contains(raw, "建议清理命令") && strings.Contains(raw, "验证命令")
		for _, ln := range strings.Split(raw, "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.Count(t, "|") >= 2 && (strings.Contains(t, "位置") || strings.Contains(t, "指纹")) && (strings.Contains(t, "建议清理") || strings.Contains(t, "验证")) {
				continue // 表头行
			}
			if strings.HasPrefix(t, "|--") || strings.HasPrefix(t, "| --") || strings.HasPrefix(t, "|---") {
				continue // 分隔行
			}
			if !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "|") && !handoverEntryRe.MatchString(t) {
				continue // 叙述段（标题/说明）不按条目判
			}
			lineOK := false
			// 表数据行（≥4 管道、非表头）：在四列表头清单内即按行承载位置/指纹+命令列判齐
			if quadTableHeader && strings.HasPrefix(t, "|") && strings.Count(t, "|") >= 4 {
				lineOK = true
			}
			for _, q := range quad {
				if strings.Contains(t, q) || strings.Contains(strings.ToLower(t), strings.ToLower(alt[q][0])) {
					lineOK = true
					break
				}
			}
			if !lineOK {
				tl := strings.ToLower(t)
				for _, d := range dispositionSemantics {
					if strings.Contains(tl, d) {
						lineOK = true
						break
					}
				}
			}
			if !lineOK && strings.Contains(t, "不适用") && (strings.Contains(t, "理由") || strings.Contains(t, "原因") || strings.Contains(t, "依据") || strings.Contains(t, "（") || strings.Contains(t, "(")) {
				lineOK = true
			}
			if lineOK {
				entryOK++
			} else {
				entryBad++
			}
		}
		if entryBad > 0 {
			return []string{fmt.Sprintf(
				"v8.7.0 移交四元组门：%s 有 %d 条移交项缺四要素（位置/指纹/建议清理命令/验证命令）且无不适用声明或处置结论——逐条补齐（不适用写「不适用+理由」）后重新收口", f.Path, entryBad)}
		}
		if entryOK > 0 {
			continue
		}
		// 文件级兜底：无条目行时按整文件判定——空集声明/处置语义/表格形态/四要素。
		if strings.Contains(low, "空集") || strings.Contains(low, "无待续") || strings.Contains(low, "0 条") || strings.Contains(low, "0条") {
			continue
		}
		dispOK := false
		for _, d := range dispositionSemantics {
			if strings.Contains(low, d) {
				dispOK = true
				break
			}
		}
		if dispOK {
			continue
		}
		if strings.Contains(raw, "建议清理命令") && strings.Contains(raw, "验证命令") {
			continue
		}
		tableRows := 0
		for _, ln := range strings.Split(raw, "\n") {
			if strings.Count(ln, "|") >= 4 && strings.Count(ln, "命令") >= 2 {
				tableRows++
			}
		}
		if tableRows >= 1 && (strings.Contains(raw, "建议清理命令") || strings.Contains(raw, "清理命令")) && strings.Contains(raw, "验证命令") {
			continue
		}
		if entryOK > 0 {
			continue
		}
		// 无条目行（纯说明文件）按文件级四要素兜底判定
		for _, q := range quad {
			if strings.Contains(raw, q) {
				continue
			}
			hit := false
			for _, a := range alt[q] {
				if strings.Contains(low, strings.ToLower(a)) {
					hit = true
					break
				}
			}
			if !hit {
				return []string{fmt.Sprintf(
					"v8.7.0 移交四元组门：%s 缺移交四要素之一「%s」——每条移交项必须含 位置/指纹/建议清理命令/验证命令（条目不适用的写明「不适用+理由」），或按叙述式逐条写明处置结论（已补测/移交/作废+依据），补齐后重新收口", f.Path, q)}
			}
		}
	}
	return nil
}

// fanoutHintMessage G1.6：并行扇出软提示（不拦截）——s4 第 8/16/24 轮固定节点，
// 零 spawn_subagent 且本阶段覆盖单元 ≥12 时提示可并行；提示不计产出、不占门语义。
func (o *Orchestrator) fanoutHintMessage(p *store.Project, stageID string, iter, spawned int) string {
	if stageID != "s4" {
		return ""
	}
	if iter != 7 && iter != 15 && iter != 23 {
		return ""
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.FanoutHint }) {
		return ""
	}
	if spawned > 0 {
		return ""
	}
	cov, _ := o.store.ListCoverage(p.ID)
	stageEntries := 0
	for _, c := range cov {
		if c.Stage == stageID {
			stageEntries++
		}
	}
	if stageEntries < 12 {
		return ""
	}
	return fmt.Sprintf("ℹ️ 并行扇出提示（v8.7.0 G1.6，仅信息）：本阶段已登记 %d 个覆盖单元但仍零 spawn_subagent——若存在 ≥3 个相互独立的测试单元（不同目标/不同漏洞类、互不依赖），建议 spawn_subagent 并行派发（每项一个子代理，共享黑板/覆盖矩阵），主头用 poll_subagents 收结果；有依赖或同目标高强度的动作不扇出（限速优先于速度）。", stageEntries)
}

// fanoutInc / fanoutCount G1.6 计数器（进程内，重启重置可接受——提示是节流不是审计）。
func (o *Orchestrator) fanoutInc(projectID, stageID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fanoutCalls == nil {
		o.fanoutCalls = map[string]int{}
	}
	o.fanoutCalls[projectID+"|"+stageID]++
}

func (o *Orchestrator) fanoutCount(projectID, stageID string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.fanoutCalls[projectID+"|"+stageID]
}

// coreLoopFor v8.7.0 B2：宪法组合——通用核 + 阶段附加（s4/s5 基线降档与收敛收口；
// s6/s7 清理铁律）+ 重跑/续跑附加（跨续跑累计轮次>0 或预算耗尽续跑）。空段跳过。
func (o *Orchestrator) coreLoopFor(stageID string, state *store.StageState) string {
	parts := []string{o.coreLoop}
	if stageID == "s4" || stageID == "s5" {
		parts = append(parts, o.coreS4S5)
	}
	if stageID == "s6" || stageID == "s7" {
		parts = append(parts, o.coreS67)
	}
	if state != nil && (state.Iterations > 0 || strings.Contains(state.PauseReason, "预算")) {
		parts = append(parts, o.coreResume)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n\n")
}

// v8.7.0 R1 技能预载（docs/优化方案_提示词与技能库简化_三视角_v8.7.0 §三 R1）：
// S4 技能加载实证 0.9 次/类——方法论送达不足是假阴性主因之一。预载按目标特征选 ≤8 技能
// 注入 s4 上下文包（一次性），把「想起来才载」变为「开工即有」。guard.skill_preload 回退。

// preloadFamilies 特征 → 技能清单（ID 与 skills/ 一致；顺序即优先序）。
var preloadFamilies = []struct {
	keywords []string // 命中语料（资产 Detail/Value、黑板 behavior 事实）
	skills   []string
}{
	{[]string{"java", "spring", "tomcat", "jboss", "weblogic", "struts", "fastjson", "shiro", "jackson"},
		[]string{"java-deser-playbook", "spring-family"}},
	{[]string{"thinkphp", "php", "laravel", "yii"},
		[]string{"php-family"}},
	{[]string{".net", "asp.net", "iis"},
		[]string{"dotnet-family"}},
	{[]string{"wordpress", "wp-json", "drupal", "joomla", "dedecms", "用友", "金和", "泛微", "致远", "通达"},
		[]string{"cms-playbook"}},
	{[]string{"login", "登录", "sso", "oauth", "saml", "认证", "register", "注册", "session"},
		[]string{"identity-bootstrapping", "authz-diff", "session-management"}},
	{[]string{"upload", "上传", "附件", "头像"},
		[]string{"upload-bypass"}},
	{[]string{"api", "graphql", "swagger", "openapi", "rest"},
		[]string{"api-idor", "graphql-websocket"}},
	{[]string{"js-challenge-waf", "rate-limited", "closed-site", "gateway-filter", "瑞数", "加速乐", "cloudflare"},
		[]string{"channel-first", "waf-fingerprint"}},
	{[]string{"mysql", "postgres", "sqlserver", "mongo", "redis", "数据库"},
		[]string{"database-postex"}},
}

// preloadSkillIDs 计算预载清单：特征命中族 + 全项目兜底（evidence-standard、
// capability-primitive-search），去重、上限 8、保持优先序。
func (o *Orchestrator) preloadSkillIDs(p *store.Project) []string {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.SkillPreload }) {
		return nil
	}
	var corpus strings.Builder
	if assets, err := o.store.ListAssets(p.ID); err == nil {
		for _, a := range assets {
			corpus.WriteString(strings.ToLower(a.Value + " " + a.Detail + " " + a.Type))
		}
	}
	if facts, _ := o.store.ListFacts(p.ID, 50); facts != nil {
		for _, f := range facts {
			if strings.Contains(strings.ToLower(f.Key), "behavior") {
				corpus.WriteString(" " + strings.ToLower(f.Value + " " + f.Note))
			}
		}
	}
	text := corpus.String()
	seen := map[string]bool{}
	ids := make([]string, 0, 8)
	budget := 0
	const preloadBudgetTokens = 16000 // 最坏组合实测 19.4K——超帽跳过低优先技能，护住 S4 上下文包
	add := func(id string) {
		if id == "" || seen[id] || len(ids) >= 8 {
			return
		}
		sk := o.skills.Get(id)
		if sk == nil {
			return // 技能库无此 ID（裁剪部署）跳过，不占名额
		}
		// 预算帽：按 CJK 口径估算正文 token，超帽跳过；首个入选技能恒保留（兜底证据标准）
		cost := estStringTokens(sk.Body) + 40
		if len(ids) > 0 && budget+cost > preloadBudgetTokens {
			return
		}
		budget += cost
		seen[id] = true
		ids = append(ids, id)
	}
	// 兜底优先入列（证据标准与凑链是全项目方法）
	for _, id := range []string{"evidence-standard", "capability-primitive-search"} {
		add(id)
	}
	// 专项勾选：specA 项目预载 LLM 方法论；specB1/B2 专项头自带完整步骤，不在此重复
	for _, sp := range p.Specializations {
		if sp == "A" {
			add("llm-top10")
		}
	}
	for _, fam := range preloadFamilies {
		hit := false
		for _, kw := range fam.keywords {
			if strings.Contains(text, kw) {
				hit = true
				break
			}
		}
		if hit {
			for _, id := range fam.skills {
				add(id)
			}
		}
	}
	return ids
}

// skillPreloadBlock 上下文包注入块：技能正文全量（平均 1.5K tok/技能，8 个约 12K，
// 单次注入摊薄整个 S4 阶段的载入往返与遗漏风险）。
func (o *Orchestrator) skillPreloadBlock(p *store.Project, ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n### 预载技能（v8.7.0 R1——按目标特征预载，正文已在本块，无需再 load_skill；未覆盖的类别仍按索引按需载入）\n")
	for _, id := range ids {
		sk := o.skills.Get(id)
		if sk == nil {
			continue
		}
		b.WriteString("\n#### load_skill[" + id + "] " + sk.Title + "\n\n" + sk.Body + "\n")
	}
	return b.String()
}

// reflectMaterialBlock v8.7.0 R2：反思门素材块——ruled_out 深度摘要（depth/classes/
// 假设计数）+ 交付物清单 + 反驳式审查指令。审查者从「看不到实质只能格式挑刺」变为
// 「拿得到结论明细做技术反驳」。
func (o *Orchestrator) reflectMaterialBlock(p *store.Project, stageID string) string {
	var b strings.Builder
	b.WriteString("\n### 审查素材（v8.7.0 反驳式复核）\n")
	cov, _ := o.store.ListCoverage(p.ID)
	ruled := 0
	for _, c := range cov {
		if c.Stage == stageID && c.Status == "ruled_out" {
			ruled++
			if ruled <= 12 {
				hypN := 0
				if c.HypothesesJSON != "" {
					var hs []map[string]any
					if json.Unmarshal([]byte(c.HypothesesJSON), &hs) == nil {
						hypN = len(hs)
					}
				}
				b.WriteString(fmt.Sprintf("- ruled_out %s × %s｜depth=%s｜classes=%s｜假设 %d 条｜notes=%s\n",
					c.Endpoint, c.VulnClass, c.Depth, strings.Join(c.Classes, "/"), hypN, truncateText(c.Notes, 80)))
			}
		}
	}
	if ruled == 0 {
		b.WriteString("-（本阶段无 ruled_out 条目——请检查是否有「漏登记阴性结论」而非「零阴性」）\n")
	} else if ruled > 12 {
		b.WriteString(fmt.Sprintf("-（其余 %d 条见覆盖矩阵页，重点抽查前 12 条的排除依据）\n", ruled-12))
	}
	if files, err := o.listWorkspaceFiles(p.ID, "deliverables"); err == nil {
		names := make([]string, 0, 8)
		for i, f := range files {
			if i >= 8 {
				break
			}
			names = append(names, f.Path)
		}
		b.WriteString("- 本阶段交付物：" + strings.Join(names, "、") + "\n")
	}
	b.WriteString("\n**审查指令（反驳式）**：请先挑 3 条本阶段最关键的结论（确证 finding、高危 ruled_out、needs_follow_up 移交）尝试反驳——排除依据是否有阴性对照、是否存在更简单的攻击路径被跳过、移交是否具备恢复条件；反驳不成立才 PASS，发现实质缺口即 BLOCK 并点名。\n")
	return b.String()
}

// isReflectTerminalError v8.7.0 R2：反思门终态错误判定——思考耗尽/finish_reason=length
// 类空回复在同一素材同一预算下重试必然再空（178 次空回复 ×3 重试实证），立即退出走确定性门。
func isReflectTerminalError(err error) bool {
	if err == nil {
		return false
	}
	e := err.Error()
	return strings.Contains(e, "思考耗尽") || strings.Contains(e, "finish_reason=length")
}

// estTokensForBlock 预载块 token 估算（复用 estStringTokens 的 CJK 口径，测试与预算帽共用）。
func estTokensForBlock(s string) int { return estStringTokens(s) }
