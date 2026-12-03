// v3.6.0 阶段内并行扇出（受控子代理）：
// 主头把相互独立的测试单元（多 endpoint×漏洞类、多目录枚举、多指纹验证）派发给
// 最多 N 个子代理并行推进——每个子代理独立消息链，共享同一黑板/覆盖矩阵/审批矩阵；
// 主头用 poll_subagents 收结果并整合收口。对标 strix agents_graph / CAI 并行 worker，
// 直击「严格串行 + 60 轮预算结构性不足」的吞吐瓶颈。
//
// 安全边界：
//   - 子代理工具面是主头的**子集**（无 complete_stage/loopback/plan_subtasks/ask/
//     request_approval——改变流程状态与人工屏障类动作只属于主头）；
//   - 命令仍走同一审批矩阵（项目策略），L2 高危照样拦截/留痕；
//   - 熔断级联：项目 Kill → 取消全部子代理 ctx → 在途 LLM 调用中断；
//   - 上限：每项目并发子代理 ≤ engine.max_subagents（默认 3），单轮次 ≤ engine.max_subagent_rounds（默认 12）。
package engine

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"strings"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

// SubAgentRun 一次子代理运行的档案。
type SubAgentRun struct {
	ID        string
	ProjectID string
	Stage     string
	Objective string
	Status    string // running/finished/killed/failed
	Rounds    int
	Summary   string
	StartedAt time.Time
	EndedAt   time.Time
	Attempts  int // v5.5.0（修复方案 F）：LLM 调用累计尝试次数（含重试），poll 可观测

	reported bool // poll_subagents 已向主头汇报过最终结果
	cancel   context.CancelFunc
}

// subAgentLLMRetries v5.5.0（修复方案 F）：瞬时 LLM 错误的有界重试（线性退避 2s/5s/10s）。
// 原实现单次失败即整跑 failed、产出静默蒸发（无重试+结果只在内存摘要）。
// 重试安全性：Chat 调用失败意味着本轮没有产出任何 tool_calls，不存在已执行的副作用可重放；
// 上一轮工具结果已在 msgs 中，恢复续发不会重复执行任何工具。Kill（ctx 取消）不重试。
const subAgentLLMRetries = 3

var subAgentTools = map[string]bool{
	"run_command": true, "run_async": true, "poll_async": true,
	"write_file": true, "read_file": true, "list_files": true,
	"record_finding": true, "record_asset": true, "record_timeline": true,
	"upsert_fact": true, "record_loot": true, "update_coverage": true,
	"load_skill": true, "search_memory": true, "install_tool": true, "hexstrike_command": true,
	// v5.5.0（修复方案 A/F）：带态测试进子代理工具面（角色矩阵扇出复放依赖 http_request/cred_command）；
	// 凭据管理类动作（store/revoke）仍只属于主头。
	"http_request": true, "cred_command": true, "list_credentials": true,
	// v6.4.0（S4-⑪）：台账登记类工具进子代理工具面——C27 queued_vt 桶（record_vt）与 C28
	// 候选归位（record_candidate/update_candidate）在并行扇出场景不再依赖主头 poll 后转登
	//（待验证/未定性线索由最贴近的一线即时入账本，防简报遗漏；bbolt 事务串行化，
	// 与 record_finding 同级风险面，不改流程状态、不触发审批）。
	"record_vt": true, "update_vt": true, "record_candidate": true, "update_candidate": true,
	// v8.9.0（方案 §5.1）：身份台账登记/流转进子代理工具面——并行扇出场景身份状态变化
	// 由最贴近的一线即时留痕（与 record_vt 同级风险面，bbolt 事务串行化）。
	"record_identity": true, "update_identity": true,
	// v6.5.0（S5-⑧）：逐目标隔离批量通道进子代理工具面——多目标 S5 扇出单元做同构批量
	// 利用/验证（同一 PoC/探针跨目标投递）不再退化为逐目标 run_command（轮次按目标数
	// 线性折损）；与 run_command 同级风险面，审批与模板/实例风险一致性由引擎执行时统一强制。
	"run_batch": true,
}

// subAgentToolDefs 主头工具面的受控子集（按白名单过滤）。
func (o *Orchestrator) subAgentToolDefs() []llm.ToolDef {
	var out []llm.ToolDef
	for _, t := range o.toolDefs() {
		if subAgentTools[t.Name] {
			out = append(out, t)
		}
	}
	return out
}

const subAgentCharter = `你是九头鸟的「子代理」：由主头派生，专责完成一个明确定义的测试目标。

## 子代理守则
1. 只做派发目标相关的工作，不要扩大攻击面；范围外资产只记录不访问。
2. 你拥有独立的轮次预算（%d 轮），到轮次将自动结束——优先完成目标内最有价值的验证。
3. 你的发现必须实时 record_finding / update_coverage / upsert_fact 入库（与主头共享黑板），不要攒到最后；**待验证/未定性线索立即 record_vt / record_candidate 入账本（与主头共享验证队列与候选账本），不要攒在结果简报里**。
4. 全部红线与深度测试纪律见执行循环宪法（同主头）：禁破坏性、生产数据只做存在性证明、命令留证。
5. 完成或确认无法推进时，输出一段「结果简报」纯文本（做了什么/确证了什么/未完成什么），不要调用主头专属工具（如 complete_stage——不在你的工具面里，调用会报错）。`

// subagentRoundsCap v4.4：单子代理轮次硬上限从 20 提至 30（方向二D 扇出扩容：
// 多目标项目的子代理要跑完整五轨最小层，12-20 轮不够；并发上限仍由 engine.max_subagents 控制）。
const subagentRoundsCap = 30

// clampSubagentRounds v4.4：子代理轮次钳制（<=0 取默认；上限 subagentRoundsCap）——纯函数便于单测。
func clampSubagentRounds(rounds, def int) int {
	if rounds <= 0 {
		rounds = def
	}
	if rounds > subagentRoundsCap {
		rounds = subagentRoundsCap
	}
	return rounds
}

// spawnSubAgent 派发一个子代理（异步启动，立即返回 job id）。
func (o *Orchestrator) spawnSubAgent(ctx context.Context, p *store.Project, stageID, objective string, rounds int) (string, error) {
	// v8.8.0（方案 §12.3 ⑤/§14.1 P0-04/§4.3 项目状态机）：停止/暂停信号传播到所有执行通道
	// ——KILLED（熔断后不接受新动作）与 PAUSED（允许行为只有只读查看与调整计划）均拒绝派发
	// 子代理（自主执行通道）。Kill 已级联终止在途子代理；finishRun 收尾同步回收，防残留。
	if p.Status == "killed" || p.Status == "paused" {
		o.log(p, stageID, "⛔ 子代理派发被拒绝：项目处于 "+p.Status+" 状态（停止/暂停信号传播到所有执行通道）")
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: stageID,
			Type: "command", Input: "spawn_subagent " + truncateText(objective, 120),
			Output: "项目状态 " + p.Status + "：不接受新子代理派发",
			Risk:   tools.Forbidden, ApprovedBy: "kill-switch-gate"})
		return "", fmt.Errorf("项目 %s 状态不接受子代理派发（暂停/熔断后自主执行通道关闭；人工恢复请显式继续项目）", p.Status)
	}
	if o.cfg.Engine.MaxSubagents <= 0 {
		return "", fmt.Errorf("并行扇出未启用（engine.max_subagents=0）")
	}
	if strings.TrimSpace(objective) == "" {
		return "", fmt.Errorf("objective 为空")
	}
	rounds = clampSubagentRounds(rounds, o.cfg.Engine.MaxSubagentRounds)
	o.subMu.Lock()
	if o.subRuns == nil {
		o.subRuns = map[string]map[string]*SubAgentRun{}
	}
	running := 0
	for _, r := range o.subRuns[p.ID] {
		if r.Status == "running" {
			running++
		}
	}
	if running >= o.cfg.Engine.MaxSubagents {
		o.subMu.Unlock()
		return "", fmt.Errorf("子代理并发已达上限（%d），请先 poll_subagents 收结果", o.cfg.Engine.MaxSubagents)
	}
	id := fmt.Sprintf("sub-%s-%d", stageID, time.Now().UnixNano()%100000)
	// v5.1.2 P1 修复：并行 spawn 同纳秒窗口取模高概率碰撞 → 注册表后写覆盖先写、
	// 旧子代理失联（不可 poll/kill/取消）；追加 2 字节随机后缀消除碰撞。
	var rb [2]byte
	if _, rerr := crand.Read(rb[:]); rerr == nil {
		id = fmt.Sprintf("%s-%x", id, rb)
	}
	// v8.2.0 S6（三视角审计·实战 D-2）：objective 上限 300→2000；仍超限时回执显式标注
	// ——扇出判据残缺不得静默（主头此前收到的成功回执无任何截断提示）。
	objTruncated := len([]rune(objective)) > 2000
	run := &SubAgentRun{ID: id, ProjectID: p.ID, Stage: stageID,
		Objective: truncateText(objective, 2000), Rounds: rounds,
		Status: "running", StartedAt: time.Now()}
	runCtx, cancel := context.WithCancel(ctx)
	run.cancel = cancel
	if o.subRuns[p.ID] == nil {
		o.subRuns[p.ID] = map[string]*SubAgentRun{}
	}
	o.subRuns[p.ID][id] = run
	o.subMu.Unlock()

	go func() {
		defer o.recoverEnginePanic(p, run.Stage, "runSubAgent") // v8.2.0 E7
		o.runSubAgent(runCtx, p, run)
	}()
	o.log(p, stageID, fmt.Sprintf("🧩 子代理 %s 已派发（预算 %d 轮）：%s", id, rounds, truncateText(objective, 120)))
	msg := fmt.Sprintf("子代理已启动 id=%s（并发预算 %d 轮）。继续派发其他独立单元或做主头工作，稍后用 poll_subagents 收结果；收口前必须确认全部子代理已结束。", id, rounds)
	if objTruncated {
		msg += "\n⚠ objective 超长已截断至 2000 字——派发判据可能残缺：请拆分为多个子代理，或把完整判据写入工作区文件后只派发「目标摘要+文件路径」。"
	}
	return msg, nil
}

// runSubAgent 子代理执行循环（独立消息链，复用主头 dispatch——审批/留证/限流全部同权）。
func (o *Orchestrator) runSubAgent(ctx context.Context, p *store.Project, run *SubAgentRun) {
	// v6.0.1（连带修复，race detector 实证）：终态字段写入原在锁外（Lock/Unlock 空临界区），
	// 与 pollSubAgents 持锁读 run.Status/reported 构成数据竞争。写入移入锁内。
	defer func() {
		o.subMu.Lock()
		run.EndedAt = time.Now()
		if run.Status == "running" {
			run.Status = "finished"
		}
		o.subMu.Unlock()
	}()
	head, ok := o.heads[run.Stage]
	headName := ""
	headBody := ""
	if ok && head != nil {
		headName = head.Name
		// v5.8.0（审计 Top#7）：子代理注入完整阶段头正文——此前只有阶段名，复杂任务
		// 拆给子代理后变成通用扫描（丢失阶段专属操作细节与收口要求）。
		headBody = head.Body
	}
	lite := config.FlagOrDefault(o.cfg.Engine.SubagentLite, false) // v7.5.0（D1）
	headSection := ""
	if lite {
		// v7.5.0（D1 精简模式）：不再复制完整阶段头正文（最大 6.6K est）——子代理以派发
		// 目标+宪法+守则为准（红线/纪律全在 loop-core 与守则内，合规面不减）；主头仍持
		// 全量上下文做整合决策。默认关闭，启用前须 eval 回归（方案核对结论 D1 条款）。
		headSection = "## 派发你的主头阶段：" + headName + "（精简模式：阶段专属细节以派发目标与宪法为准；完成后以「结果简报」收口，不调用主头专属工具）"
	} else {
		headSection = "## 派发你的主头阶段：" + headName + "\n\n" + headBody +
			"\n\n（以上为所属阶段头的完整步骤与纪律；子代理收口以「结果简报」替代 complete_stage，不触发阶段状态机）"
	}
	sys := strings.Join([]string{
		"[[SUBAGENT:" + run.ID + "]]",
		o.coreLoop, // 宪法恒在（合规红线/深度测试纪律不减——D1 精简只砍头正文与上下文包）
		fmt.Sprintf(subAgentCharter, run.Rounds),
		headSection,
	}, "\n\n")
	pack := ""
	if lite {
		pack = o.buildSubagentPack(p, run.Objective, run.Stage)
	} else {
		pack = o.buildContextPack(p, run.Stage)
	}
	msgs := []llm.Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: fmt.Sprintf("## 派发目标\n%s\n\n## 项目\n- 目标: %s\n- 授权范围与红线见下\n\n%s",
			run.Objective, firstLine(p.Target), pack)},
	}
	tools := o.subAgentToolDefs()
	cli, model := o.clientFor(p)
	// v7.5.0（D3）：子代理自持执行监控（循环签名/回放拦截与主头同权——打转的子代理
	// 此前可烧满 30 轮 ×3 重试无任何介入）。
	subMon := &execMonitor{dupCounts: map[string]int{}, replays: map[string]string{}}
	replayOn := config.FlagOrDefault(o.cfg.Engine.ReplayIntercept, true)
	for i := 0; i < run.Rounds; i++ {
		if ctx.Err() != nil {
			o.subMu.Lock()
			run.Status = "killed" // v8.2.0 E4：早退终态写收敛进锁（poll/kill 并发读）
			o.subMu.Unlock()
			return
		}
		// v5.9.0（方案 P1-4）：子代理与主代理统一预算——每轮前查项目 token 上限，
		// 超限即停（此前主项目预算熔断后子代理继续烧钱，审计 B5/P1 缺陷）。
		// v7.5.0（D3）：预算口径补全局 fallback（只配 max_project_tokens 时子代理此前不受约束）。
		tokBudget := p.BudgetTokens
		if tokBudget <= 0 {
			tokBudget = int64(o.cfg.MaxProjectTokens)
		}
		if tokBudget > 0 && o.projectTokens(p.ID) >= tokBudget {
			o.subMu.Lock()
			run.Status = "killed" // v8.2.0 E4：早退终态写收敛进锁
			run.Summary = "项目 token 预算耗尽（与主代理统一熔断口径）"
			o.subMu.Unlock()
			o.log(p, run.Stage, fmt.Sprintf("🧩 子代理 %s 因项目预算耗尽终止", run.ID))
			return
		}
		// v5.9.0（方案 P1-4）：子代理窗口压缩——与主阶段同口径（长任务消息链不再无限增长）
		// v7.5.0（D3）：压缩升级为可恢复版（receipts 归档与主链同权——原存根不可恢复，
		// 丢失回执曾诱发子代理重复检索/重跑）。
		subArchive := func(stage, content string) string {
			content = maskSensitiveText(content)
			rid, rerr := o.store.SaveReceipt(p.ID, stage, content)
			if rerr != nil {
				return ""
			}
			return rid
		}
		if cm, nc := compactMsgsWithArchive(msgs, o.cfg.Engine.ContextBudgetTokens, o.cfg.Engine.ContextKeepRecent, subArchive); nc > 0 {
			msgs = cm
			o.log(p, run.Stage, fmt.Sprintf("🧹 子代理 %s 上下文压缩：%d 条旧消息存根化（原文已归档可按 receipt id 检索）", run.ID, nc))
			// v7.5.0（E1）：子代理混合压缩与主链同权（仅压缩事件时注入；摘要器共用 aux+LRU）
			if hybrid := compactHybrid(msgs, o.cfg.Engine.ContextKeepRecent, o.compactionSummarizer(p, run.Stage)); hybrid != "" {
				msgs = append(msgs, llm.Message{Role: "user", Content: hybrid})
			}
		}
		// v5.5.0（修复方案 F）：LLM 瞬时错误有界重试（2s/5s/10s 退避）——
		// Chat 失败时本轮无 tool_calls 产出，重试不重放任何工具副作用；Kill 不重试。
		var resp llm.Message
		var usage llm.Usage
		var err error
		for attempt := 1; attempt <= subAgentLLMRetries; attempt++ {
			o.subMu.Lock()
			run.Attempts++ // 累计尝试次数（跨轮累计，poll 可观测；v8.2.0 E4 收敛进锁）
			o.subMu.Unlock()
			resp, usage, err = cli.Chat(ctx, model, msgs, tools, o.cfg.LLM.Temperature, o.cfg.LLM.MaxTokens)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				break
			}
			if attempt < subAgentLLMRetries {
				backoff := time.Duration(2*attempt+1) * time.Second // 2s/5s/10s 线性退避
				select {
				case <-ctx.Done():
				case <-time.After(backoff):
				}
			}
		}
		if err != nil {
			o.subMu.Lock() // v8.2.0 E4：早退终态写收敛进锁
			if ctx.Err() != nil {
				run.Status = "killed"
			} else {
				run.Status = "failed"
				run.Summary = fmt.Sprintf("LLM 调用失败（重试 %d 次后放弃）: %s", subAgentLLMRetries, truncateText(err.Error(), 200))
			}
			o.subMu.Unlock()
			return
		}
		o.accountUsageC(p, run.Stage, usage, usageCtx{kind: "subagent", msgs: msgs, tools: tools, resp: &resp}) // v7.5.0（A3/A4）
		if len(resp.ToolCalls) == 0 {
			// 纯文本 = 结果简报，子代理收工
			o.subMu.Lock() // v8.2.0 E4：简报写收敛进锁
			run.Summary = truncateText(strings.TrimSpace(resp.Content), 2000)
			if run.Summary == "" {
				run.Summary = "（子代理未产出简报）"
			}
			o.subMu.Unlock()
			return
		}
		msgs = append(msgs, resp)
		for _, tc := range resp.ToolCalls {
			// v7.5.0（D3/D4）：循环签名检测 + 回放拦截与主头同权（execMonitor 非并发安全，
			// 子代理链串行安全）。回放在分发**之前**拦截——同参第 3 次调用不再真实重发。
			if replayOn {
				if text, hit := subMon.replayCheck(tc.Name, tc.Arguments); hit {
					o.log(p, run.Stage, fmt.Sprintf("🧩 子代理 %s 重复调用拦截回放：%s", run.ID, tc.Name))
					msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: tc.ID, Content: o.wrapResult(tc.Name, text)})
					continue
				}
			}
			result := o.dispatch(ctx, p, run.Stage, tc)
			result = o.monitorCheck(ctx, p, run.Stage, subMon, tc, result)
			if replayOn {
				subMon.replayRecord(tc.Name, tc.Arguments, result)
			}
			msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: tc.ID, Content: o.wrapResult(tc.Name, result)})
		}
		// v7.5.0（E1）：子代理混合压缩与主链同权（摘要器共用 aux+LRU；开关关闭时零调用）
		if hybrid := compactHybrid(msgs, o.cfg.Engine.ContextKeepRecent, o.compactionSummarizer(p, run.Stage)); hybrid != "" {
			msgs = append(msgs, llm.Message{Role: "user", Content: hybrid})
		}
	}
	run.Summary = fmt.Sprintf("（达到子代理轮次上限 %d 轮，按已入库发现/覆盖度为准；未完成部分由主头决定是否续派）", run.Rounds)
}

// pollSubAgents 收子代理结果：运行中的报进度，已结束且未汇报过的报简报并标记已消费。
func (o *Orchestrator) pollSubAgents(p *store.Project) string {
	o.subMu.Lock()
	defer o.subMu.Unlock()
	runs := o.subRuns[p.ID]
	if len(runs) == 0 {
		return "当前项目没有子代理记录。"
	}
	var b strings.Builder
	runningAll, finished := 0, 0
	for id, r := range runs {
		if r.Status == "running" {
			runningAll++
			fmt.Fprintf(&b, "🧩 [%s] running（第 %d 轮内）目标: %s\n", id, r.Rounds, truncateText(r.Objective, 100))
			continue
		}
		if r.reported {
			continue
		}
		r.reported = true
		finished++
		fmt.Fprintf(&b, "🧩 [%s] %s — %s\n", id, r.Status, truncateText(r.Summary, 800))
	}
	if b.Len() == 0 {
		return fmt.Sprintf("子代理均已收结果并整合（历史 %d 条）。", len(runs))
	}
	_ = runningAll
	_ = finished
	return strings.TrimRight(b.String(), "\n")
}

// killSubAgents 熔断/收口前终止项目全部在途子代理。
func (o *Orchestrator) killSubAgents(projectID string) int {
	o.subMu.Lock()
	defer o.subMu.Unlock()
	n := 0
	for _, r := range o.subRuns[projectID] {
		if r.Status == "running" {
			r.Status = "killed"
			if r.cancel != nil {
				r.cancel()
			}
			n++
		}
	}
	return n
}

// runningSubAgents 是否还有在途子代理（主头收口前检查）。
func (o *Orchestrator) runningSubAgents(projectID string) int {
	o.subMu.Lock()
	defer o.subMu.Unlock()
	n := 0
	for _, r := range o.subRuns[projectID] {
		if r.Status == "running" {
			n++
		}
	}
	return n
}

// SubAgentSnapshots 供 Web 只读展示：项目全部子代理档案（不标记消费）。
func (o *Orchestrator) SubAgentSnapshots(projectID string) []map[string]any {
	o.subMu.Lock()
	defer o.subMu.Unlock()
	out := []map[string]any{}
	for id, r := range o.subRuns[projectID] {
		out = append(out, map[string]any{
			"id": id, "stage": r.Stage, "objective": r.Objective,
			"status": r.Status, "rounds": r.Rounds, "summary": r.Summary,
			"started_at": r.StartedAt.Format(time.RFC3339),
		})
	}
	// 最近派发的在前
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j]["started_at"].(string) > out[i]["started_at"].(string) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
