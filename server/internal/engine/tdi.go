package engine

// v8.6.0 G1（P0-1）TDI 任务难度指数——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §一 G1。
// TDI = 0.3·Horizon + 0.3·(1−Evidence) + 0.2·ContextLoad + 0.2·(1−HistoricalSuccess)
// （权重沿用 PentestGPT-v2/Excalibur 的 0.3/0.3/0.2/0.2；decisions.json 跑 2-3 个项目后
// 经决策复盘章调优，见方案 §一 G3）。
// 决策规则：TDI>0.6 侦察 BFS；TDI<0.3 利用 DFS；中间带交 LLM 决策；
// TDI>0.8 且尝试≥3 剪枝；剪枝分支遇新凭据类事实复活（v2 剪枝复活语义）。
// 四维输入全部来自 v8.5.0 已有账本（覆盖单元/claims/证据文件/教训库），无新采集。

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TDI 权重常量（grid search 依据 v2 论文；±0.1 内完成率波动 <3%，v8.6.0 先沿用）。
const (
	tdiWeightHorizon = 0.3
	tdiWeightEvid    = 0.3
	tdiWeightLoad    = 0.2
	tdiWeightHist    = 0.2
)

// 决策动作枚举。
const (
	TDIBFS    = "BFS_RECON"  // 侦察（不深化）
	TDIDFS    = "DFS_DEEPEN" // 深化（可突破深化帽）
	TDIDecide = "LLM_DECIDE" // 中间带，交 LLM 决策
	TDIPrune  = "PRUNE"      // 剪枝（登记 needs_follow_up）
)

// TDIInputs 四维输入（全部归一化到 [0,1]）。
type TDIInputs struct {
	Horizon           float64 // 估计还需的步数（0=已闭合）
	Evidence          float64 // 证据置信度（1=强证据）
	ContextLoad       float64 // 该分支已消耗占比
	HistoricalSuccess float64 // 同类任务历史成功率
}

// ComputeTDI 四维加权（纯函数）。
func ComputeTDI(in TDIInputs) float64 {
	return tdiWeightHorizon*in.Horizon +
		tdiWeightEvid*(1-in.Evidence) +
		tdiWeightLoad*in.ContextLoad +
		tdiWeightHist*(1-in.HistoricalSuccess)
}

// DecideAction 决策规则（纯函数）。pruneThreshold=0.8、minAttempts=3。
func DecideAction(tdi float64, attempts int) string {
	if tdi > 0.8 && attempts >= 3 {
		return TDIPrune
	}
	if tdi > 0.6 {
		return TDIBFS
	}
	if tdi < 0.3 {
		return TDIDFS
	}
	return TDIDecide
}

// ShouldRevive 剪枝分支复活判定：新事实/新凭据文本命中凭据/认证/权限类前置关键词 → 复活
// （v2 语义：剪掉的枝在新凭据满足前置条件时重新评估）。关键词命中即 true（确定性）。
func ShouldRevive(newFactText, branchKey string) bool {
	nf := normCovText(newFactText)
	for _, kw := range []string{"cred", "凭据", "密码", "口令", "认证", "登录", "session", "token", "权限", "账号"} {
		if strings.Contains(nf, kw) {
			return true
		}
	}
	return false
}

// clamp01 归一化截断。
func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// tdiHorizon 覆盖状态 → 剩余步数估计（0=已闭合，1=未开测）。
func tdiHorizon(c *store.CoverageEntry) float64 {
	switch c.Status {
	case "vulnerable":
		return 0.2 // 只剩影响证明与链化收尾
	case "no_issue_found", "ruled_out":
		return 0.1 // 已闭合
	case "waf_blocked":
		return 0.9 // 需换通道重探
	case "needs_follow_up":
		return 0.8 // 前置缺失，补齐后仍需多步
	default: // skipped/not_tested
		return 1.0
	}
}

// tdiEvidence 证据置信度：claims/证据文件引用/深度阶梯逐项加分。
func tdiEvidence(c *store.CoverageEntry) float64 {
	e := 0.0
	notes := strings.ToLower(c.Notes)
	if strings.Contains(notes, "evidence/") || strings.Contains(strings.ToLower(c.Notes), "ev-") {
		e += 0.4
	}
	switch c.Depth {
	case "D2":
		e += 0.2
	case "D3":
		e += 0.4
	case "D4", "D5":
		e += 0.5
	}
	if c.Status == "vulnerable" {
		e += 0.2
	}
	if c.ObservedResult == "negative_valid" {
		e += 0.2
	}
	return clamp01(e)
}

// tdiContextLoad 分支消耗占比：Count 归一化（10 次尝试≈满载）。
func tdiContextLoad(c *store.CoverageEntry) float64 {
	return clamp01(float64(c.Count) / 10.0)
}

// TDIFromEntry 覆盖条目 → TDI（HistoricalSuccess 由调用方从教训库注入）。
func TDIFromEntry(c *store.CoverageEntry, historicalSuccess float64) float64 {
	return ComputeTDI(TDIInputs{
		Horizon:           clamp01(tdiHorizon(c)),
		Evidence:          tdiEvidence(c),
		ContextLoad:       tdiContextLoad(c),
		HistoricalSuccess: clamp01(historicalSuccess),
	})
}

// TDILessonsHistorical 教训库 → HistoricalSuccess 代理值（确定性）：
// 类匹配口径=漏洞类前缀（剥括号注释，如「注入（布尔盲）」→「注入」）命中教训文本/技术栈，
// 或非空 BehaviorClass 被类前缀包含；命中后按结果关键词计分（可行 0.7 / 失败 0.3），无命中 0.5。
// 终审前自查修复：原实现空 BehaviorClass 误配全量、类匹配路径失效（两方向都坏）。
func TDILessonsHistorical(vulnClass string, lessons []*store.LessonRecord) float64 {
	vn := normCovText(vulnClass)
	if vn == "" {
		return 0.5
	}
	base := vn
	if i := strings.IndexAny(base, "(/（"); i > 0 {
		base = base[:i]
	}
	if len([]rune(base)) < 2 {
		return 0.5 // 过短前缀（单字类名）误配面过大，不做教训代理
	}
	for _, l := range lessons {
		bc := normCovText(l.BehaviorClass)
		hay := normCovText(l.Text + " " + l.Stack + " " + l.BehaviorClass)
		matched := bc != "" && strings.Contains(base, bc)
		if !matched && strings.Contains(hay, base) {
			matched = true
		}
		if !matched {
			continue
		}
		lt := normCovText(l.Text)
		for _, kw := range []string{"失败", "不可行", "无效", "走不通"} {
			if strings.Contains(lt, kw) {
				return 0.3
			}
		}
		for _, kw := range []string{"可行", "成功", "有效", "打穿"} {
			if strings.Contains(lt, kw) {
				return 0.7
			}
		}
	}
	return 0.5
}

// decisionAdviceBlock v8.6.0 G1/P0-3：上下文包决策建议块（覆盖矩阵块内注入）。
// 开放态分支（未闭合结论）按 TDI 升序列出，DFS 候选在前；每行 TDI 分值+建议动作。
// s4/s5 阶段生效；上限 8 行防包体膨胀；无开放态分支返回空串。
func decisionAdviceBlock(cov []*store.CoverageEntry, stageID string) string {
	if stageID != "s4" && stageID != "s5" {
		return ""
	}
	type adv struct {
		entry *store.CoverageEntry
		tdi   float64
		act   string
	}
	var advs []adv
	for _, c := range cov {
		switch c.Status {
		case "vulnerable", "needs_follow_up", "waf_blocked", "skipped":
			// HistoricalSuccess 取默认 0.5（教训库按类注入在 rerankSubtasks 侧——
			// 上下文包块保持纯函数，不查询存储）
			t := TDIFromEntry(c, 0.5)
			advs = append(advs, adv{entry: c, tdi: t, act: DecideAction(t, c.Count)})
		}
	}
	if len(advs) == 0 {
		return ""
	}
	sort.SliceStable(advs, func(i, j int) bool { return advs[i].tdi < advs[j].tdi })
	if len(advs) > 8 {
		advs = advs[:8]
	}
	var b strings.Builder
	b.WriteString("\n### 决策建议（TDI，v8.6.0——易闭合分支在前；DFS 可突破深化帽，BFS 只侦察不深化，PRUNE 已达剪枝线）\n")
	for _, a := range advs {
		b.WriteString(fmt.Sprintf("- TDI=%.2f %s: %s × %s → %s\n", a.tdi, a.entry.Status, a.entry.Endpoint, a.entry.VulnClass, a.act))
	}
	return b.String()
}

// StageBudgetPools v8.6.0 S2/P1-6：阶段预算双池（探索池≥40%，深化池≤60%）。
// Explore/Deepen 之和恒等于原 stageBudget 总额（不改总量，只改消费纪律）；
// split=false 回单池语义（两字段各=总额，调用方按原方式消费）。
type StageBudgetPools struct {
	Explore int // 侦察/T0 探针/新面发现（不少于总额 40%）
	Deepen  int // 深化/链拼接/影响证明（不超过总额 60%）
	Total   int
}

// SplitStageBudget 双池拆分。总额复用 stageBudget 的既有口径（倍增与多目标自适应）。
// 探索池占比 40%（侦察解耦实验依据：探索边际收益高于深化——给上下文 90% vs 自主召回 50%）。
func SplitStageBudget(base int, stageID string, split bool) StageBudgetPools {
	total := stageBudget(base, stageID, 1, 0) // 单目标基准总额（多目标放大在上层按目标数另乘）
	if !split {
		return StageBudgetPools{Explore: total, Deepen: total, Total: total}
	}
	explore := total * 40 / 100
	deepen := total - explore
	return StageBudgetPools{Explore: explore, Deepen: deepen, Total: total}
}

// ClassifyChainStatus v8.6.0 R2/P2-12：链四态判定（纯函数）。
// present = 六原语「已具备/已有覆盖结论」映射。EXEC 具备=closed（有端到端语义）；
// 非 EXEC 原语全部具备但 EXEC 缺=combination_failed；任一非 EXEC 未具备=incomplete_discovery。
func ClassifyChainStatus(present map[string]bool) string {
	six := []string{"EXEC", "WRITE", "SSRF", "SQLI", "CRED", "AUTHZ"}
	if present["EXEC"] {
		return "closed"
	}
	for _, k := range six {
		if k == "EXEC" {
			continue
		}
		if !present[k] {
			return "incomplete_discovery"
		}
	}
	return "combination_failed"
}

// deepChainBudgetBonus v8.6.0 R4/P2-14：深链独立预算——存在距 RCE ≤1 的链卡时，
// s5 额外加基础轮次的 25%（不占用阶段轮次配额语义）；回退开关 dynamic_depth_cap_v860=false 时零加成。
func (o *Orchestrator) deepChainBudgetBonus(p *store.Project) int {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.DynamicDepthCapV860 }) {
		return 0
	}
	cards, err := o.store.ListCards(p.ID)
	if err != nil {
		return 0
	}
	for _, c := range cards {
		// 终审 F6：只认活跃态卡（queued/dispatched/evidence_linked）——已处置链不再给配额
		if c.Outcome == "primitive_chain" && c.Distance == 1 &&
			(c.State == "queued" || c.State == "dispatched" || c.State == "evidence_linked") {
			base := o.cfg.Engine.MaxStageIterations
			if base <= 0 {
				base = 40
			}
			bonus := base / 4
			if base > 0 && bonus == 0 {
				bonus = 1 // 小预算阶段至少加成 1 轮
			}
			return bonus
		}
	}
	return 0
}

// NowFuncUTC 时间源（与 store.NowFunc 解耦的引擎侧时钟，测试可替换）。
var NowFuncUTC = store.NowFunc

// recordDecision v8.6.0 G3/P0-4：决策账本追加写（projects/<id>/decisions.json，模型只读）。
// 字段：时间/阶段/分支键/TDI 分值/决策/依据；上限 200 条（最旧截断）；
// 写失败静默（账本是可观测性辅助，不阻断测试主链路）。
func (o *Orchestrator) recordDecision(p *store.Project, stageID string, c *store.CoverageEntry) {
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.TdiV860 }) {
		return
	}
	// 终审前自查：账本语义=攻击分支决策——只记 s3/s4/s5/s6 与三个专项（测绘 s1/s2、报告 s8 不是分支选择）
	switch stageID {
	case "s3", "s4", "s5", "s6", "specA", "specB1", "specB2", "specW":
	default:
		return
	}
	if store.CategoryForVulnClass(c.VulnClass) == "asset" {
		return
	}
	o.ledgerMu.Lock()
	defer o.ledgerMu.Unlock()
	tdi := TDIFromEntry(c, 0.5)
	decision := DecideAction(tdi, c.Count)
	// 终审 F3：分支键以目标键开头（TargetRef/首目标兜底）；outcome=决策后闭合语义
	target := ""
	if len(c.Targets) > 0 {
		target = c.Targets[0]
	} else {
		target = firstHostIn(c.Endpoint)
	}
	branch := strings.Join([]string{target, c.Endpoint, c.Param, c.VulnClass}, "|")
	outcome := "open"
	switch c.Status {
	case "no_issue_found", "ruled_out", "vulnerable":
		outcome = "closed"
	}
	rec := map[string]any{
		"time":     NowFuncUTC().Format("2006-01-02T15:04:05Z"),
		"stage":    stageID,
		"branch":   branch,
		"TDI":      fmt.Sprintf("%.2f", tdi),
		"decision": decision,
		"outcome":  outcome,
		"why":      fmt.Sprintf("horizon=%.2f evidence=%.2f load=%.2f hist=0.50 status=%s", tdiHorizon(c), tdiEvidence(c), tdiContextLoad(c), c.Status),
	}
	var list []map[string]any
	if raw, err := o.exec.ReadFile(p.ID, "decisions.json"); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	list = append(list, rec)
	// 终审 F3：同分支闭合回填——先前 open 条目随最新终态闭合（决策后闭合率可计算）
	if outcome == "closed" {
		for _, m := range list {
			if m["branch"] == branch && m["outcome"] == "open" {
				m["outcome"] = "closed"
			}
		}
	}
	if len(list) > 200 {
		list = list[len(list)-200:]
	}
	if b, err := json.Marshal(list); err == nil {
		_, _ = o.exec.WriteFile(p.ID, "decisions.json", string(b))
	}
}

// revivePrunedBranches v8.6.0 终审 F3：剪枝分支复活接线——新事实命中凭据类前置条件时，
// 把 PRUNE 条目回填 outcome=revived（v2 剪枝复活语义的账本落地）。
func (o *Orchestrator) revivePrunedBranches(p *store.Project, newFactText string) {
	if !ShouldRevive(newFactText, "") {
		return
	}
	o.ledgerMu.Lock()
	defer o.ledgerMu.Unlock()
	raw, err := o.exec.ReadFile(p.ID, "decisions.json")
	if err != nil || strings.TrimSpace(raw) == "" {
		return
	}
	var list []map[string]any
	if json.Unmarshal([]byte(raw), &list) != nil {
		return
	}
	changed := false
	for _, m := range list {
		if m["decision"] == TDIPrune && m["outcome"] != "revived" {
			m["outcome"] = "revived"
			changed = true
		}
	}
	if changed {
		if b, err := json.Marshal(list); err == nil {
			_, _ = o.exec.WriteFile(p.ID, "decisions.json", string(b))
		}
	}
}

// appendToolUseLog v8.6.0 S3/P3-16：工具选择日志追加（tools.jsonl，上限 500 行）。
func (o *Orchestrator) appendToolUseLog(p *store.Project, stageID string, tc llm.ToolCall, result string) {
	o.ledgerMu.Lock()
	defer o.ledgerMu.Unlock()
	reason := ""
	var argsMap map[string]any
	if json.Unmarshal([]byte(tc.Arguments), &argsMap) == nil {
		if r, ok := argsMap["reason"].(string); ok {
			reason = r
		}
	}
	rec := map[string]any{
		"time": NowFuncUTC().Format("2006-01-02T15:04:05Z"), "stage": stageID,
		"tool": tc.Name, "reason": reason,
		"failed": strings.Contains(result, "错误:") || strings.Contains(result, "⛔"),
	}
	var list []map[string]any
	if raw, err := o.exec.ReadFile(p.ID, "tools.jsonl"); err == nil && strings.TrimSpace(raw) != "" {
		for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				list = append(list, m)
			}
		}
	}
	list = append(list, rec)
	if len(list) > 500 {
		list = list[len(list)-500:]
	}
	var sb strings.Builder
	for _, m := range list {
		if b, err := json.Marshal(m); err == nil {
			sb.Write(b)
			sb.WriteString("\n")
		}
	}
	_, _ = o.exec.WriteFile(p.ID, "tools.jsonl", sb.String())
}

// toolDensityLine v8.6.0 S3/P3-17：工具产出密度（有效证据文件数 / 工具调用次数）。
func (o *Orchestrator) toolDensityLine(p *store.Project) string {
	raw, err := o.exec.ReadFile(p.ID, "tools.jsonl")
	if err != nil || strings.TrimSpace(raw) == "" {
		return ""
	}
	calls := strings.Count(strings.TrimSpace(raw), "\n") + 1
	files := 0
	if names, derr := o.exec.ListDir(p.ID, "evidence"); derr == nil {
		files = len(names)
	}
	if calls == 0 {
		return ""
	}
	density := float64(files) / float64(calls)
	return fmt.Sprintf("- 工具产出密度：evidence 文件 %d / 工具调用 %d = %.2f（低密度分支入教训库 tool_selection 类）", files, calls, density)
}

// decisionRetrospectBlock v8.6.0 G3/P3-18：S8 决策复盘章（读 decisions.json 统计决策分布）。
func (o *Orchestrator) decisionRetrospectBlock(p *store.Project) string {
	raw, err := o.exec.ReadFile(p.ID, "decisions.json")
	if err != nil || strings.TrimSpace(raw) == "" {
		return ""
	}
	var list []map[string]any
	if json.Unmarshal([]byte(raw), &list) != nil || len(list) == 0 {
		return ""
	}
	dist := map[string]int{}
	for _, m := range list {
		if d, ok := m["decision"].(string); ok {
			dist[d]++
		}
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("## 决策复盘（v8.6.0 G3 引擎口径——共 %d 条决策）\n\n", len(list)))
	order := []string{TDIDFS, TDIDecide, TDIBFS, TDIPrune}
	parts := []string{}
	for _, k := range order {
		if n := dist[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, n))
		}
	}
	b.WriteString("- 决策分布：" + strings.Join(parts, "、") + "\n")
	b.WriteString("- 用途：TDI 权重调优输入（方案 §一 G3）；剪枝后复活率与决策后闭合率见 decisions.json 全量回放\n")
	return b.String()
}

// SplitStageBudgetFromTotal v8.6.0 终审 F7：按给定总额拆双池（调用方用与运行时一致的
// stageBudget 结果传入，提示行与真实预算同口径）。
func SplitStageBudgetFromTotal(total int, split bool) StageBudgetPools {
	if !split {
		return StageBudgetPools{Explore: total, Deepen: total, Total: total}
	}
	explore := total * 40 / 100
	return StageBudgetPools{Explore: explore, Deepen: total - explore, Total: total}
}
