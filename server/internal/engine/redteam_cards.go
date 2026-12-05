package engine

// v9.2.0 红队任务链路治理（方案《九头鸟智能体深度优化改造方案》§13 v9.2 行/§6.3）：
//   - RedTeamTaskExpired / activeRedTeamCard：任务卡有效性与匹配判定；
//   - toolRecordRTCard / toolUpdateRTCard：任务卡工具（审批联动，批准→active）；
//   - redTeamCardGate：治理门——redteam 档 L2 高影响动作（持久化/横向/提权/驻留类）
//     无有效任务卡即拒绝（RT_CARD_REQUIRED），红队模式不等于关闭限制（§6.3 原文）。
// 门接线点：approver.engineAdjudicate L2 redteam 放行前（ENGINE_L2_REDTEAM 之前）。

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

// rtCategories 任务卡类别白名单（§6.3 四类高影响动作）。
var rtCategories = map[string]bool{
	"persistence": true, "lateral": true, "privesc": true, "impact": true,
}

// rtActionKeywords 动作类命中关键词（与 preApprovedCategoryMatch 类别关键词同源口径：
// 治理门判定动作是否属于高影响类；命中即需任务卡）。
var rtActionKeywords = map[string][]string{
	"persistence": {"持久化", "persistence", "驻留", "权限维持", "计划任务", "启动项", "服务注册", "开机自启", "定时任务落盘"},
	"lateral":     {"横向", "内网", "lateral", "pivot", "凭据复用", "pass-the", "远程执行到", "横移", "内网漫游", "反弹回内网", "正向连接内网"},
	"privesc":     {"提权", "权限提升", "privesc", "suid", "sudo", "逃逸", "内核利用提权"},
	"impact":      {"数据修改", "批量写入", "影响验证", "业务影响", "批量投递"},
}

// parseImpactLevelFromText v9.7.0（方案 V1.1 §4.2 C-A）：max_impact 自由文本 → 影响级别。
// 关键词映射：只读/枚举→readonly；探测/指纹/基线→probe；写/修改/注入→write；
// 执行/利用/RCE/接管→exec。无法解析按类别推导（lateral/persistence/privesc→exec，
// impact→write），全部失败→exec fail-closed。
func parseImpactLevelFromText(text, category string) string {
	lc := strings.ToLower(text)
	switch {
	case strings.Contains(lc, "readonly") || (strings.Contains(lc, "只读") && !strings.Contains(lc, "枚举")):
		return "readonly"
	case strings.Contains(lc, "探测") || strings.Contains(lc, "指纹") || strings.Contains(lc, "probe") ||
		strings.Contains(lc, "基线") || strings.Contains(lc, "枚举"):
		return "probe"
	case strings.Contains(lc, "写") || strings.Contains(lc, "修改") || strings.Contains(lc, "注入") || strings.Contains(lc, "write"):
		return "write"
	case strings.Contains(lc, "执行") || strings.Contains(lc, "利用") || strings.Contains(lc, "rce") || strings.Contains(lc, "接管") || strings.Contains(lc, "exec"):
		return "exec"
	}
	switch category {
	case "impact":
		return "write"
	}
	return "exec"
}

// parseTimeWindow v10.0.1（P1-02 严格化）：time_window「HH:MM-HH:MM」→ 当日
// NotBefore/ExpiresAt；格式非法返回 error（原静默 nil 让非法卡"无时间限制"放行）。
func parseTimeWindow(w string) (*time.Time, *time.Time, error) {
	w = strings.TrimSpace(w)
	if w == "" {
		return nil, nil, nil // 未声明时间窗=合法（不限制）
	}
	parts := strings.SplitN(w, "-", 2)
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("时间窗格式非法: %q（仅允许 HH:MM-HH:MM）", w)
	}
	layout := "15:04"
	now := time.Now()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	s, e1 := time.Parse(layout, strings.TrimSpace(parts[0]))
	e, e2 := time.Parse(layout, strings.TrimSpace(parts[1]))
	if e1 != nil || e2 != nil {
		return nil, nil, fmt.Errorf("时间窗格式非法: %q（%v%v）", w, e1, e2)
	}
	nb := day.Add(time.Duration(s.Hour())*time.Hour + time.Duration(s.Minute())*time.Minute)
	ex := day.Add(time.Duration(e.Hour())*time.Hour + time.Duration(e.Minute())*time.Minute)
	if ex.Before(nb) { // 跨午夜窗口
		ex = ex.Add(24 * time.Hour)
	}
	return &nb, &ex, nil
}

// rtActionCategory 动作文本 → 高影响类别（未命中返回空）。
func rtActionCategory(action string) string {
	lc := strings.ToLower(action)
	for cat, kws := range rtActionKeywords {
		for _, k := range kws {
			if strings.Contains(lc, strings.ToLower(k)) {
				return cat
			}
		}
	}
	return ""
}

// RedTeamTaskExpired 任务卡过期判定（ExpiresAt 到点即失效；§6.3 时间窗语义）。
func RedTeamTaskExpired(t *store.RedTeamTask) bool {
	if t == nil || t.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*t.ExpiresAt)
}

// ---------- v9.4.0 P0-03 精确授权（方案 V1.0 §5.2/§5.3/§5.5） ----------

// RTActionRequest 规范化红队动作请求：目标/摘要/影响级别由动作文本确定性提取，
// 不接受模型自由文本作为授权凭据。
type RTActionRequest struct {
	Category     string
	Targets      []string // 从动作文本提取的 IP/域名目标集合
	ActionDigest string   // 从动作文本提取的动作摘要（卡绑定 digest 时必配）
	ImpactLevel  string   // readonly/probe/write/exec（未知 fail-closed 为 exec）
	ActionText   string   // v9.7.5：原始动作文本（AllowedActions 白名单校验用）
	ToolName     string   // v10.0.1（P1-02）：执行通道 ActionType（枚举精确匹配，非子串）
}

// rtActionTypeEnum v10.0.1（P1-02）：AllowedActions 白名单合法 ActionType 枚举——
// 建卡只接受枚举值，匹配按通道名精确相等（原 strings.Contains 子串匹配可被动作
// 文本偶然包含白名单词误放行）。
var rtActionTypeEnum = map[string]bool{
	"run_command": true, "run_async": true, "run_batch": true,
	"install_tool": true, "http_request": true, "hexstrike_command": true,
	"shell_open": true, "shell_write": true, "cred_command": true,
}

// actionTargetRe 目标提取：IPv4 与域名（范围门已有全量目标归一，此处为卡匹配口径）。
var actionTargetRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}`)

// actionDigestRe 动作摘要提取：「摘要 X」「digest:X」「action_digest X」形态。
var actionDigestRe = regexp.MustCompile(`(?:摘要|digest|action_digest)\s*[:：]?\s*([A-Za-z0-9\-]+)`)

// extractActionTargets 从动作文本提取目标集合（小写去重）。
func extractActionTargets(action string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range actionTargetRe.FindAllString(strings.ToLower(action), 16) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// extractActionDigest 从动作文本提取摘要声明。
func extractActionDigest(action string) string {
	if m := actionDigestRe.FindStringSubmatch(action); m != nil {
		return m[1]
	}
	return ""
}

// impactRank 影响级别序数（readonly 0 < probe 1 < write 2 < exec 3；未知 fail-closed 为 exec）。
var impactRankMap = map[string]int{"readonly": 0, "probe": 1, "write": 2, "exec": 3}

// extractImpactLevel v9.7.0（方案 V1.1 §4.2）：从动作文本推导影响级别（枚举/探测/指纹→
// probe；写/修改/注入→write；执行/利用→exec；无法识别 fail-closed exec）。
func extractImpactLevel(action string) string {
	lc := strings.ToLower(action)
	switch {
	case strings.Contains(lc, "枚举") || strings.Contains(lc, "探测") || strings.Contains(lc, "指纹") ||
		strings.Contains(lc, "基线") || strings.Contains(lc, "只读"):
		return "probe"
	case strings.Contains(lc, "写") || strings.Contains(lc, "修改") || strings.Contains(lc, "注入"):
		return "write"
	}
	return "exec"
}

func impactLevelOrExec(lvl string) string {
	lvl = strings.ToLower(strings.TrimSpace(lvl))
	if _, ok := impactRankMap[lvl]; ok {
		return lvl
	}
	return "exec"
}

// matchTarget 目标匹配：卡 Target 为 CIDR 网段时按网段包含判定，否则归一化互含。
func matchTarget(cardTarget string, targets []string) bool {
	ct := strings.ToLower(strings.TrimSpace(cardTarget))
	if ct == "" {
		return false
	}
	for _, tgt := range targets {
		if ct == tgt {
			return true
		}
		if strings.Contains(ct, "/") {
			if _, ipNet, err := net.ParseCIDR(ct); err == nil {
				if ip := net.ParseIP(tgt); ip != nil && ipNet.Contains(ip) {
					return true
				}
			}
		}
		// v9.7.0（方案 V1.1 §4.4 C-C）：域名后缀精确匹配——notexample.com 不得命中
		// example.com 卡（修复前双向 strings.Contains 误匹配）；IP 精确/网段 CIDR 保留。
		if isIP := net.ParseIP(tgt) != nil; isIP {
			if tgt == ct {
				return true
			}
		} else if strings.HasSuffix(tgt, "."+ct) || tgt == ct {
			return true
		}
	}
	return false
}

// matchRedTeamAuth 精确授权匹配（方案 §5.3 全维度）：类别/目标集合/action_digest/
// 时间窗/最大影响/剩余配额逐项校验；返回有效卡或带 RT_* 原因码的拒绝文本。
// store 直查纯函数——Approver 与 orchestrator 双侧共用（口径单一事实源）。
func matchRedTeamAuth(st *store.Store, projectID string, req RTActionRequest) (*store.RedTeamTask, string) {
	tasks, err := st.ListRedTeamTasks(projectID)
	if err != nil {
		return nil, "RT_CARD_REQUIRED(任务卡读取失败，fail-closed)"
	}
	// v9.7.1（方案 V1.1 §4.7 M1）：遍历全部同类卡，选第一张全条件满足的卡——
	// 修复前第一张同类卡不匹配即 return（多卡场景误拒）。全部不满足才返回最后失败原因。
	lastFail := ""
	for _, t := range tasks {
		if t.Category != req.Category {
			continue
		}
		switch t.Status {
		case "active":
		case "consumed":
			lastFail = "RT_CONSUMED(卡 " + t.ID + " 已消费，禁止重放)"
			continue
		case "cancelled":
			lastFail = "RT_CARD_CANCELLED(卡 " + t.ID + " 已撤销)"
			continue
		case "pending_approval":
			lastFail = "RT_CARD_REQUIRED(卡 " + t.ID + " 待批未激活)"
			continue
		default:
			lastFail = "RT_CARD_REQUIRED(卡 " + t.ID + " 状态非法，fail-closed: " + t.Status + ")"
			continue
		}
		if RedTeamTaskExpired(t) {
			lastFail = "RT_OUTSIDE_WINDOW(卡 " + t.ID + " 已过有效期)"
			continue
		}
		// RT-01 目标
		if len(req.Targets) == 0 {
			lastFail = "RT_TARGET_MISMATCH(动作未声明目标)"
			continue
		}
		if !matchTarget(t.Target, req.Targets) {
			lastFail = "RT_TARGET_MISMATCH(卡 " + t.ID + " 授权目标 " + t.Target + " 未覆盖动作目标 " + strings.Join(req.Targets, ",") + ")"
			continue
		}
		// RT-02/03 动作摘要
		if t.ActionDigest != "" && req.ActionDigest != t.ActionDigest {
			lastFail = "RT_ACTION_MISMATCH(卡 " + t.ID + " 绑定摘要 " + t.ActionDigest + "，动作携带 " + orDash(req.ActionDigest) + ")"
			continue
		}
		// RT-04 时间窗
		now := time.Now()
		if t.NotBefore != nil && now.Before(*t.NotBefore) {
			lastFail = "RT_OUTSIDE_WINDOW(卡 " + t.ID + " 时间窗未到)"
			continue
		}
		if RedTeamTaskExpired(t) {
			lastFail = "RT_OUTSIDE_WINDOW(卡 " + t.ID + " 已过有效期)"
			continue
		}
		// v10.0.1（P1-02）：AllowedActions 白名单按 ActionType 枚举精确匹配执行通道——
		// 原动作文本子串匹配可被偶然包含白名单词的无关命令误放行；ToolName 未知时
		// fail-closed 拒绝（通道名是治理链已知事实，不存在"无法判定"）。
		if len(t.AllowedActions) > 0 {
			tool := strings.ToLower(strings.TrimSpace(req.ToolName))
			aaMatch := false
			for _, aa := range t.AllowedActions {
				if aaLower := strings.ToLower(strings.TrimSpace(aa)); aaLower != "" && aaLower == tool {
					aaMatch = true
					break
				}
			}
			if !aaMatch {
				lastFail = "RT_ACTION_MISMATCH(卡 " + t.ID + " 白名单 [" + strings.Join(t.AllowedActions, ",") + "] 不含执行通道 " + orDash(tool) + "——枚举精确匹配)"
				continue
			}
		}
		// RT-05 影响级别
		if t.MaxImpactLevel != "" {
			if _, ok := impactRankMap[t.MaxImpactLevel]; !ok {
				lastFail = "RT_CARD_REQUIRED(卡 " + t.ID + " 影响级别字段非法，fail-closed)"
				continue
			}
			if impactRankMap[impactLevelOrExec(req.ImpactLevel)] > impactRankMap[t.MaxImpactLevel] {
				lastFail = "RT_IMPACT_EXCEEDED(动作影响 " + impactLevelOrExec(req.ImpactLevel) + " 超出卡 " + t.ID + " 上限 " + t.MaxImpactLevel + ")"
				continue
			}
		}
		// RT-06 配额
		maxN := t.MaxExecutionCount
		if maxN <= 0 {
			maxN = 1
		}
		if t.ConsumedCount >= maxN {
			lastFail = "RT_QUOTA_EXCEEDED(卡 " + t.ID + " 配额已耗尽 " + fmt.Sprintf("%d/%d", t.ConsumedCount, maxN) + ")"
			continue
		}
		return t, ""
	}
	if lastFail == "" {
		lastFail = "无同类任务卡"
	}
	return nil, "RT_CARD_REQUIRED(" + lastFail + ")"
}

// ConsumeRedTeamCard 原子扣减执行次数（bbolt 事务内读改写，并发安全；RT-06）。
// 返回空串=成功；非空=带 RT_QUOTA_EXCEEDED/RT_CONSUMED 的拒绝原因。
func ConsumeRedTeamCard(st *store.Store, projectID, cardID string) string {
	var errMsg string
	_ = st.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("rt_tasks"))
		if bkt == nil {
			errMsg = "RT_CARD_REQUIRED(任务卡桶缺失，fail-closed)"
			return nil
		}
		raw := bkt.Get([]byte(cardID))
		if raw == nil {
			errMsg = "RT_CARD_REQUIRED(任务卡不存在)"
			return nil
		}
		var c store.RedTeamTask
		if err := json.Unmarshal(raw, &c); err != nil {
			errMsg = "RT_CARD_REQUIRED(卡字段解析失败，fail-closed)"
			return nil
		}
		if c.ProjectID != projectID {
			errMsg = "RT_CARD_REQUIRED(卡归属项目不匹配，fail-closed)"
			return nil
		}
		maxN := c.MaxExecutionCount
		if maxN <= 0 {
			maxN = 1
		}
		if c.Status != "active" {
			errMsg = "RT_CONSUMED(卡状态 " + c.Status + "，禁止重放)"
			return nil
		}
		// v9.5.2（方案 V1.0 §5.3 C1）：事务内时间窗校验——match 与 consume 之间的过期
		// 竞态与直接消费路径不得绕过 RT-04（窗口闭合在扣减事务内）。
		nowT := time.Now()
		if c.NotBefore != nil && nowT.Before(*c.NotBefore) {
			errMsg = "RT_OUTSIDE_WINDOW(时间窗未到)"
			return nil
		}
		if c.ExpiresAt != nil && nowT.After(*c.ExpiresAt) {
			errMsg = "RT_OUTSIDE_WINDOW(已过有效期)"
			return nil
		}
		if c.ConsumedCount >= maxN {
			errMsg = fmt.Sprintf("RT_QUOTA_EXCEEDED(执行次数已耗尽 %d/%d)", c.ConsumedCount, maxN)
			return nil
		}
		c.ConsumedCount++
		data, merr := json.Marshal(&c)
		if merr != nil {
			errMsg = "RT_CARD_REQUIRED(序列化失败，fail-closed)"
			return nil
		}
		errMsg = ""
		return bkt.Put([]byte(cardID), data)
	})
	return errMsg
}

// rtCardBuild v10.0.1（P1-05）：红队卡字段构造（严格校验：枚举/时间窗/目标）——
// record_rt_card 工具与 Web CRUD 共用同一构造与校验口径（单一事实源）。
func rtCardBuildStage(stageID, category, target, reason, maxImpact, timeWindow string, allowedActions []string, evidenceReq, stopCondition string) (*store.RedTeamTask, string) {
	category = strings.ToLower(strings.TrimSpace(category))
	if !rtCategories[category] {
		return nil, "错误: category 仅允许 persistence/lateral/privesc/impact（§6.3 四类高影响动作）"
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, "错误: target 必填（目标级授权：网段/主机/应用——红队授权不设全项目通配）"
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, "错误: reason 必填（授权任务说明：评估目的与范围依据）"
	}
	card := &store.RedTeamTask{Stage: stageID, Category: category,
		Target: target, ActionDigest: "", TimeWindow: timeWindow,
		MaxImpact: maxImpact, EvidenceReq: evidenceReq,
		StopCondition: stopCondition, Reason: truncateText(reason, 300),
		Status: "pending_approval"}
	card.MaxImpactLevel = parseImpactLevelFromText(maxImpact, category)
	nb, ex, terr := parseTimeWindow(timeWindow)
	if terr != nil {
		return nil, "错误: " + terr.Error()
	}
	card.NotBefore, card.ExpiresAt = nb, ex
	for _, as := range allowedActions {
		as = strings.ToLower(strings.TrimSpace(as))
		if as == "" {
			continue
		}
		if !rtActionTypeEnum[as] {
			return nil, "错误: allowed_actions 仅允许 ActionType 枚举（run_command/run_async/run_batch/install_tool/http_request/hexstrike_command/shell_open/shell_write/cred_command），实得 " + as
		}
		card.AllowedActions = append(card.AllowedActions, as)
	}
	return card, ""
}

// toolRecordRTCard record_rt_card：建卡（审批联动——建卡即提 L2 工单，批准→active）。
func (o *Orchestrator) toolRecordRTCard(p *store.Project, stageID string, args map[string]any) string {
	get := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	var allowedActions []string
	if rawAA, ok := args["allowed_actions"].([]any); ok {
		for _, aa := range rawAA {
			if as, ok2 := aa.(string); ok2 && strings.TrimSpace(as) != "" {
				allowedActions = append(allowedActions, strings.TrimSpace(as))
			}
		}
	}
	card, errTxt := rtCardBuildStage(stageID, get("category"), get("target"), get("reason"),
		get("max_impact"), get("time_window"), allowedActions, get("evidence_req"), get("stop_condition"))
	if errTxt != "" {
		return errTxt
	}
	card.ProjectID = p.ID
	id, err := o.store.AddRedTeamTask(card)
	if err != nil {
		return "错误: " + err.Error()
	}
	// 审批联动（非阻塞建卡待批语义）：卡=显式独立授权任务，工单 kind=rt_card 绑定卡 ID——
	// 人工在 Web 批准后 Decide 联动置 active（§6.3：授权任务须人工核签，非自动放行）。
	apID, aerr := o.store.AddApproval(&store.Approval{ProjectID: p.ID, Stage: stageID,
		Action:  fmt.Sprintf("红队授权任务卡 %s：%s 类动作 @ %s（最大影响: %s；时间窗: %s）——批准即激活该卡，对应类 L2 动作放行", id, card.Category, card.Target, orDash(card.MaxImpact), orDash(card.TimeWindow)),
		Risk:    tools.L2High, Status: "pending", Mode: "manual", Kind: "rt_card", Target: id,
		ExpiresAt: expIn(30 * time.Minute)})
	if aerr != nil {
		card.Status = "cancelled"
		_ = o.store.UpsertRedTeamTask(card)
		return "错误: 审批工单创建失败，卡已撤销——" + aerr.Error()
	}
	card.ApprovalID = apID
	_ = o.store.UpsertRedTeamTask(card)
	o.log(p, stageID, fmt.Sprintf("🟥 红队任务卡 %s 待批（%s 类 @ %s，工单 %s）——批准后对应类 L2 动作放行", id, card.Category, card.Target, apID))
	return fmt.Sprintf("已建红队授权任务卡 %s（pending_approval：%s 类 @ %s；工单 %s 待人工批准——批准即激活；最大影响=%s 时间窗=%s 证据要求=%s 停止条件=%s）。激活前对应类 L2 动作被 RT_CARD_REQUIRED 拦截；到期自动失效。",
		id, card.Category, card.Target, apID, orDash(card.MaxImpact), orDash(card.TimeWindow), orDash(card.EvidenceReq), orDash(card.StopCondition))
}

// expIn v9.2.0：N 时长后的过期时间指针（工单有效期，P0-03 同款口径）。
func expIn(d time.Duration) *time.Time {
	t := time.Now().Add(d)
	return &t
}

// toolUpdateRTCard update_rt_card：任务卡流转（consumed/cancelled；active 卡可续期）。
func (o *Orchestrator) toolUpdateRTCard(p *store.Project, stageID string, args map[string]any) string {
	get := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	id := get("id")
	if id == "" {
		return "错误: id 必填（record_rt_card 返回的 rt- 编号）"
	}
	reason := get("reason")
	if reason == "" {
		return "错误: reason 必填（流转依据留痕）"
	}
	card, err := o.store.GetRedTeamTask(p.ID, id)
	if err != nil {
		return "错误: 未找到任务卡 " + id
	}
	state := strings.ToLower(get("state"))
	switch state {
	case "consumed", "cancelled":
		card.Status = state
	case "active":
		if card.Status != "pending_approval" && card.Status != "cancelled" {
			return fmt.Sprintf("错误: 任务卡 %s 当前 %s——仅 pending_approval/cancelled 可置 active（active 由审批联动产生）", id, card.Status)
		}
		card.Status = "active"
	default:
		return "错误: state 仅允许 active/consumed/cancelled"
	}
	if raw := get("expires_at"); raw != "" {
		exp, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			return "错误: expires_at 须为 RFC3339 格式"
		}
		card.ExpiresAt = &exp
	}
	if err := o.store.UpsertRedTeamTask(card); err != nil {
		return "错误: " + err.Error()
	}
	o.log(p, stageID, fmt.Sprintf("🟥 红队任务卡 %s → %s（%s）", id, card.Status, truncateText(reason, 80)))
	_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
		Event: "红队任务卡流转", Detail: fmt.Sprintf("%s %s 类 @ %s → %s，依据: %s", id, card.Category, card.Target, card.Status, truncateText(reason, 120))})
	return fmt.Sprintf("任务卡 %s 已流转至 %s（%s 类 @ %s）。", id, card.Status, card.Category, card.Target)
}

// RedTeamSnapshots v9.2.1：项目红队任务卡只读投影（Web 指挥室消费——active 卡类别/目标/
// 状态/到期/最大影响可见；与 IdentitySnapshots 同款只读模式）。
func (o *Orchestrator) RedTeamSnapshots(projectID string) []map[string]any {
	tasks, err := o.store.ListRedTeamTasks(projectID)
	if err != nil {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		row := map[string]any{
			"id": t.ID, "category": t.Category, "target": t.Target,
			"status": t.Status, "max_impact": t.MaxImpact, "time_window": t.TimeWindow,
			"evidence_req": t.EvidenceReq, "stop_condition": t.StopCondition,
			"approval_id": t.ApprovalID, "reason": t.Reason,
			"created_at": t.CreatedAt.Format("2006-01-02 15:04:05"),
		}
		if t.ExpiresAt != nil {
			row["expires_at"] = t.ExpiresAt.Format("2006-01-02 15:04:05")
			row["expired"] = RedTeamTaskExpired(t)
		}
		out = append(out, row)
	}
	return out
}
