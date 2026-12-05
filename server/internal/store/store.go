// Package store 基于 bbolt 的持久化层：项目状态、发现、资产、时间线、审批与证据链。
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"jiutouniao/internal/events"
)

var (
	bucketProjects   = []byte("projects")
	bucketFindings   = []byte("findings")
	bucketAssets     = []byte("assets")
	bucketTimeline   = []byte("timeline")
	bucketApprovals  = []byte("approvals")
	bucketEvidence   = []byte("evidence")
	bucketCoverage   = []byte("coverage")
	bucketUsage      = []byte("usage")
	bucketUsageCalls = []byte("usage_calls") // v7.5.0（A4）：逐调用明细账（种类维度环形 5000 行）
	bucketSettings   = []byte("settings")
	bucketChats      = []byte("chats")
	bucketStream     = []byte("stream")
	// v7.4.3 执行流滚动归档：live 桶只保最近 streamKeepPerProject 条，淘汰件转入本桶
	//（键同 stream=ID|seq）——控制台自建留痕只挪不删，刷新/分页可回填全量历史。
	bucketStreamArchive = []byte("stream_archive")
	bucketSubtasks      = []byte("subtasks")
	// v7.4.3 子任务重建归档：plan_subtasks 全量重建前的旧计划转入本桶（键=ST 编号），
	// 历史计划不再蒸发（回环/重进阶段的重建可追溯）。
	bucketSubtaskArchive = []byte("subtask_archive")
	bucketAsks           = []byte("asks")
	bucketFacts          = []byte("facts") // v3.3.0 项目黑板（事实账本）
	bucketLoot           = []byte("loot")  // v3.3.0 战利品库（凭据/票据/flag 掩码登记）
	// v5.5.0 能力修复：结构化凭据仓库（静态加密，明文仅执行瞬间解密）与压缩前工具回执归档（按 receipt id 可检索原文）
	bucketCredentials = []byte("credentials")
	bucketIdentities  = []byte("identities") // v8.9.0（方案 §5.1）：身份台账——七态身份模型单一事实源
	bucketRTTasks     = []byte("rt_tasks")   // v9.2.0（方案 §6.3）：红队授权任务卡——高影响动作显式独立授权单一事实源
	bucketAttackGraph = []byte("attack_graphs") // v9.5.0（方案 V1.0 §8.1）：攻击路径图——E4 产物单一事实源
	bucketTaskGraphs  = []byte("task_graphs")   // v9.6.0（方案 V1.0 §7.4 P0-05）：任务图快照——调度状态持久化/恢复
	bucketPermits     = []byte("permits")       // v9.7.0（方案 V1.1 §3.4）：执行许可——PEP→Sandbox 执行凭据
	bucketEndpoints    = []byte("endpoints")    // v9.5.0（方案 V1.0 §8.1）：规范化端点实体
	bucketAuditEvents  = []byte("audit_events") // v9.5.0（方案 V1.0 §8.4）：统一审计事件（追加不可变）
	bucketReceipts    = []byte("receipts")
	bucketLessons     = []byte("lessons") // v3.4.0 组织级教训库（跨项目脱敏经验）
	bucketVTs         = []byte("vts")     // v4.6 A2 验证队列（VerificationTask 一等对象）
	// v6.0.1 P5（fix-plan 20261122）：未定性候选账本——实证"待评估"悬空态（GetCaptchaImg 案：
	// 非 finding/非 VT/非排除，收口时无人负责）是漏报温床；候选必须三态归档有归宿。
	bucketCandidates = []byte("candidates")
	bucketAutonomy   = []byte("autonomy") // v7.1.0 PAE 自主决策账本：提议→裁决→结果三元组全程留痕（Web「自主决策」页 / S8 复盘章 / autonomy.json 同源）
	bucketCards      = []byte("cards")    // v7.1.0 A2 执行卡状态机（P1-lite）：引擎维护的 (stage×C-xx×target) 投影账本——模型零簿记，收口五态统计由状态机直出
)

// CardRecord v7.1.0 A2 执行卡状态机记录：C-xx 引用（来自 update_coverage Endpoint/Notes
// 或 record_vt title/启动条件）即卡片键的一部分。状态机：queued（VT 登记）→
// dispatched（覆盖投递）→ evidence_linked（结论附证据）→ dispositioned（结论态落账）。
type CardRecord struct {
	ID        string    `json:"id"` // EC- 前缀
	ProjectID string    `json:"project_id"`
	Stage     string    `json:"stage"`
	Class     string    `json:"class"`  // C-xx（27 类编号）
	Target    string    `json:"target"` // 目标/组（多目标复合键；单目标可空）
	State     string    `json:"state"`  // queued/dispatched/evidence_linked/dispositioned
	Outcome   string    `json:"outcome,omitempty"`
	// v8.6.0 R1/R2（终审批次）：距 RCE 原语数与链四态（incomplete_discovery/combination_failed/
	// blocked_by_prereq/closed）——原语链加权推进与断裂显式诊断的结构化事实源
	Distance    int    `json:"distance,omitempty"`
	ChainStatus string `json:"chain_status,omitempty"`
	Evidence  string    `json:"evidence,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AutonomyRecord v7.1.0 PAE（提议-裁决-升维）自主决策账本单条记录：
// LLM 经 propose 工具提交结构化提议，引擎裁决器按确定性规则集核验并落 verdict，
// 结果经 update_proposal 回写 outcome——全链无人工裁决点，用户事后在账本可见效果。
type AutonomyRecord struct {
	ID        string     `json:"id"` // PR-xxxx（提议编号）
	ProjectID string     `json:"project_id"`
	Stage     string     `json:"stage"`                   // 提议所在阶段
	Kind      string     `json:"kind"`                    // loopback_focus/budget_transfer/replan_delta/depth_extend/mutation_campaign/chain_plan/explorer_mission/lateral_edge/retest_card
	Rationale string     `json:"rationale"`               // 一句话可证伪理由
	Evidence  []string   `json:"evidence_refs,omitempty"` // 证据引用（evidence/ 路径 / fact: / F- / VT- / CD-）
	Focus     string     `json:"focus,omitempty"`         // 聚焦范围摘要（目标/类/端点）
	CostNote  string     `json:"cost_note,omitempty"`     // 成本预估（轮次/请求）
	Verdict   string     `json:"verdict"`                 // approved/modified/denied/conservative_fallback/shadow_recorded/cancelled
	Rules     []string   `json:"rule_hits,omitempty"`     // 命中的规则 id
	Reason    string     `json:"reason,omitempty"`        // 原因码与说明（机读原因码 + 人类可读）
	Outcome   string     `json:"outcome,omitempty"`       // 结果回填（update_proposal：产出 F-/VT-/coverage 归宿）
	CreatedAt time.Time  `json:"created_at"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

// ---------- 记录结构 ----------

type Project struct {
	ID                string                 `json:"id"`
	Name              string                 `json:"name"`
	Target            string                 `json:"target"`
	Scope             string                 `json:"scope"`
	ROE               string                 `json:"roe"`
	TestType          string                 `json:"test_type"`                     // 黑盒/灰盒/白盒
	TimeWindow        string                 `json:"time_window"`                   // 测试时间窗口
	Contact           string                 `json:"contact"`                       // 应急联系人
	SuccessCriteria   string                 `json:"success_criteria"`              // 测试目的 / 成功标准
	AuthInfo          string                 `json:"auth_info"`                     // 认证会话（可选·登录后测试）
	ExecutionProfile  string                 `json:"execution_profile"`             // v5.3.1/v8.0.0：执行档 production_safe（标准渗透·默认）/redteam（红队；旧 isolated_lab 读侧等价映射）——引擎逐动作强制校验
	PostExploit       bool                   `json:"post_exploit"`                  // v5.3.7：后渗透勾选——false（默认）s6 整段 skipped（范围决策非漏测），true 按流水线正常执行
	StrictScope       bool                   `json:"strict_scope"`                  // 严格限定范围（只测给定目标）
	BudgetTokens      int64                  `json:"budget_tokens"`                 // 项目级 Token 预算（0=用全局配置）
	BudgetGrants      int64                  `json:"budget_grants"`                 // v7.7.2：手动续跑预算授予累计（护栏上限 = BudgetTokens/MaxProjectTokens + BudgetGrants）
	Authorized        bool                   `json:"authorized"`                    // 创建时勾选授权确认（视为已授权开工）
	OOBRequired       bool                   `json:"oob_required"`                  // v6.1.0（方案⑪）：项目显式声明需要 OOB 回连通道——S1 收口核验 channel.txt
	ROEAcknowledgedAt string                 `json:"roe_acknowledged_at,omitempty"` // v6.1.0（方案⑩）：ROE 红线四要素经 request_user_input(purpose=roe_ack) 确认的 UTC 时间——确认前命令通道全部拦截
	ModelID           string                 `json:"model_id"`                      // 本项目使用的模型（空=默认模型）
	AutoApprove       string                 `json:"auto_approve"`                  // 审批策略：engine（v7.1.0 全局默认，双空语义裁决）/manual/l1/all；空=全局配置
	PreApproved       string                 `json:"pre_approved"`                  // v6.0.0：预批准档 none（默认人工）/all（全通过——含提权/横向及后续新增类别）/逗号类别（privesc,lateral,persistence）；仅自动签人工核签环节，治理门照常前置
	Specializations   []string               `json:"specializations"`               // A / B1 / B2
	Status            string                 `json:"status"`                        // created/running/paused/killed/done
	CurrentStage      string                 `json:"current_stage"`
	CreatedAt         time.Time              `json:"created_at"`
	StartedAt         string                 `json:"started_at,omitempty"`  // v2.6：首次启动时间（断点续跑不重置，仪表盘运行时长基准）
	FinishedAt        string                 `json:"finished_at,omitempty"` // v2.6：终态时间（done/failed/killed），仪表盘总耗时基准
	StageStates       map[string]*StageState `json:"stage_states"`          // key: stage id（s0..s9, specA/B1/B2）
	KillReason        string                 `json:"kill_reason,omitempty"`
	// v6.4.0（S4-⑩）：项目级累计回环消费数——loopback 上限（LoopbackMaxRuns）的真实口径
	// 持久化（原实现仅进程内存 map，服务重启清零=额度重置为 3 次）。
	LoopUsed int `json:"loop_used,omitempty"`
}

// StageState 单个阶段头的执行状态。
type StageState struct {
	Status       string   `json:"status"` // pending/running/done/skipped/failed
	Summary      string   `json:"summary,omitempty"`
	Deliverables []string `json:"deliverables,omitempty"`
	Iterations   int      `json:"iterations"`
	StartedAt    string   `json:"started_at,omitempty"`
	// v8.2.0 S4：本次运行起点（beginStageRun 每次覆盖）——重跑/续跑场景的「新增文件」
	// 校验以此为准；StartedAt 保持首次进入（耗时图基准）。
	RunStartedAt string `json:"run_started_at,omitempty"`
	EndedAt      string `json:"ended_at,omitempty"`
	Review       string `json:"review,omitempty"`        // 反思门审查意见（PentAGI reflector 移植）
	ReviewRounds int    `json:"review_rounds,omitempty"` // 反思门已拦截次数（上限 2，防死循环）
	// v4.8 M5：反思门 LLM 调用失败计数（重试 3 次全败记 1 次）——按阶段统计自查可靠性，
	// 持续高失败时 buildContextPack 注入修复提示（M5 频次监控）。
	ReflectFailures int `json:"reflect_failures,omitempty"`
	// v5.5.0：预算耗尽暂停语义（budget_exhausted_policy=pause 时）——阶段可续跑而非被代收口为 done。
	// PauseReason 记录暂停原因，人工提升预算或手动重跑该阶段后从 pending 继续。
	PauseReason string `json:"pause_reason,omitempty"`
	// v5.9.1：最后活动时间（每次 runStage 进入刷新；StartedAt 保持首次进入——
	// 重入/断点续跑不覆盖，阶段耗时图反映真实起点）。
	LastActiveAt string `json:"last_active_at,omitempty"`
	// v6.4.0（S4-⑤）：V3 两清单结构化落库（ready_but_unexecuted/l2_approved_unused）——
	// 收口与代收口路径写入本字段，S5 上下文「S4 移交项」块与 v3HandoverIssues 承接对账的
	// 数据源。原实现只落时间线（上下文仅最近 15 条窗口，可能挤出）与影子交付物文件（引擎不读），
	// S5 承接反蒸发（s5.md:14）无机械对账依据。
	V3Ready []string `json:"v3_ready,omitempty"`
	V3L2    []string `json:"v3_l2,omitempty"`
	// v6.4.0（S4-⑩）：回环重入原因——loopback 入队成功时写入目标阶段，重跑阶段开工由
	// buildContextPack 注入「回环重入原因」块（S4 二次进入直击回环线索，不再靠模型翻时间线）；
	// 该阶段收口成功后清空。
	ReentryReason string `json:"reentry_reason,omitempty"`
	// v7.2.0 B3 planDelta：测试中新 in_scope 资产触发计划重排的版本计数——每次 planDelta
	// 执行卡生成 Bump +1，S4 上下文注入「计划版本」供逐类对账表版本化追溯（P2 计划版本化）。
	PlanVersion int `json:"plan_version,omitempty"`
	// v6.5.0（S5-⑥）：预算冲刺预警已注入标记——触发条件从 remain == budget/3 精确等于
	// 改为进入「剩 ≤1/3」阈值区间后首轮触发一次（budget 非 3 的倍数时旧条件永不命中，
	// 多目标放大后最常见的预算形态整段丢失 V3 就绪投递引导）；runStage 启动复位
	// （重跑/回环重入可再次触发），同一次运行内不重复注入。
	SprintNotified bool `json:"sprint_notified,omitempty"`
	// v7.6.0（B2③）：预算耗尽自动续跑已用次数（上限 1）——首耗尽自动收割-续跑，第二次耗尽
	// 才暂停等人工；流水线据此区分「自动续跑」与「人工提额重跑」。
	BudgetResumes int `json:"budget_resumes,omitempty"`
	// v7.6.0（B3）：收口确定性门连击追踪——同指纹连续拦截轮次与首次拦截时刻（15 分钟
	// 硬时间盒）；连击 ≥2 自动附导师会诊，超时转 quality-pending 人工通道。
	GateFP           string `json:"gate_fp,omitempty"`
	GateStreak       int    `json:"gate_streak,omitempty"`
	FirstGateBlockAt string `json:"first_gate_block_at,omitempty"`
}

// FindingClaim v4.6 E1：结论-证据判据串（断言与所引文件内容的机械绑定）。
// record_finding 时由引擎逐条校验 file 存在且含 must_contain，杜绝"空 jar"式断言脱钩。
// FindingRefutation v9.0.0 反证检查单条：排除的替代解释 + 排除依据（方案 §1.2 反证检查；
// 工具告警/版本命中/WAF 放行/测试账号特权等替代解释必须逐一排除，高危确证 ≥1 条）。
type FindingRefutation struct {
	Assumption string `json:"assumption"` // 被排除的替代解释（如「WAF 对该路径放行导致的假阳性」）
	RuledOut   string `json:"ruled_out"`  // 排除依据（复测路径/对照观测/配置核对）
}

type FindingClaim struct {
	File        string `json:"file"`         // 工作区相对路径（evidence/…）
	MustContain string `json:"must_contain"` // 必须出现在该文件中的判据串
}

// FindingPOC v5.3.6：POC 自包含展示（Burp 式请求/响应原始文本对）——模型登记发现时提供，
// 未提供时 Web 层从命令类证据记录自动回填（Input=请求侧，Output=响应侧）。
type FindingPOC struct {
	Request    string `json:"request"`
	Response   string `json:"response"`
	Backfilled bool   `json:"backfilled,omitempty"` // true=证据回填（非模型原始提供）
}

type Finding struct {
	ID         string `json:"id"`
	ProjectID  string `json:"project_id"`
	Stage      string `json:"stage"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`      // 高/中/低/信息
	CWE        string `json:"cwe,omitempty"` // v2.7 A4：标准编号，如 CWE-89 / CWE-79（Nebula 式映射）
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`            // 确证/疑似/待查
	Access     string `json:"access,omitempty"`      // v4.4 利用前提：anonymous/pre-auth/post-auth（S5 队列消费依据）
	ImpactRank int    `json:"impact_rank,omitempty"` // v4.4 影响排序 1-6（1=RCE系…5=上传落点，6=其余；0=未标注。v6.4.0 S4-④ 档位与 s4.md/record_vt priority 三处归一）
	// v6.4.0（S4-⑥）：移交路线（browser-auth=认证受阻移交 S5-2a / cli=CLI 投递器 / manual=人工读码等）。
	// s4.md:37「browser-auth 路线移交」从自由文本升级为结构化锚点——S5 移交项注入块与
	// v3HandoverIssues 承接对账消费；旧数据 detail 文本标记由引擎等价识别（orchestrator）。
	Route string `json:"route,omitempty"`
	// v6.9.0（S8-⑤）：逐目标归属（与 Asset.TargetRef 口径同源）——多目标报告按目标组织与
	// S8 反向对账分组（S8-③）的结构化事实源；空=全局/单目标（行为与 v6.8.0 一致，
	// 标题词边界文本匹配为回退路径）。
	TargetRef string `json:"target_ref,omitempty"`
	// v7.9.0 R1（优化方案 §三）：六原语标注（EXEC/WRITE/SSRF/SQLI/CRED/AUTHZ，多值）——
	// attack-graph 引擎重生成（primitiveMatrixDraft）与「解锁边=身份」标注的结构化事实源；
	// 旧数据为空 → 文本回退（detail 含原语关键词时离线工具可推断）。
	Primitives []string `json:"primitives,omitempty"`
	// v8.4.0 方案v2 §2.1 报告-账本回写：S8 收口后新增/修订自动置位（引擎写侧单一事实源）——
	// S8 反向对账门消费其要求报告增补（版本递增+增补记录节），禁止补测轮产出滞留账本不入报告。
	// 复核 H3：post_closure_round 来源标记——收口后哪一轮写入（值=写入方 stage）。
	PostClosure    bool   `json:"post_closure,omitempty"`
	PostClosureRef string `json:"post_closure_ref,omitempty"`
	// v4.6 E4 可利用性双维：verified（已实测利用）/ conditional（条件性，schema 未知等）/ untested（未投递）。
	// 高危+untested 由引擎自动降级为中级呈现（F2320 双轨定级口径固化）。
	Exploitability string         `json:"exploitability,omitempty"`
	// v9.0.0（方案 §1.2/§13 v9.0 漏洞确证引擎）：确证四件套补齐——前置条件结构化、反证检查、
	// 候选溯源。高危确证零反证确定性拒绝（EnforceRefutationCheck）；claims/poc 承载行为观察，
	// impact_rank/ladder 承载影响证明，本三字段补前置/反证/链路溯源。
	Preconditions []string            `json:"preconditions,omitempty"` // 前置条件（可达性/身份/版本前提，逐条结构化）
	Source        string              `json:"source,omitempty"`        // v9.0.0（方案 §1.2）：发现来源溯源 manual_test/tool_alert/version_match/anomaly——非实测来源不得直接确证（引擎强制降级疑似）
	Refutations   []FindingRefutation `json:"refutations,omitempty"`   // 反证检查（替代解释→排除依据，高危确证必填 ≥1）
	CandidateRef  string              `json:"candidate_ref,omitempty"` // 候选溯源（CD- 编号；候选账本→发现的双向链）
	Claims         []FindingClaim `json:"claims,omitempty"`      // v4.6 E1 判据串（肯定/否定断言均应有）
	Remediation    string         `json:"remediation,omitempty"` // v5.3.6：修复建议（LLM 登记时提供；旧数据为空→UI 显示「未填写」）
	POC            []FindingPOC   `json:"poc,omitempty"`         // v5.3.6：POC 请求/响应对（≤5 组，单侧 ≤16KB 截断）
	EvidenceIDs    []string       `json:"evidence_ids"`          // v5.3.6 起参数废弃：模型不再显式提供，一律引擎自动关联真实证据编号；字段保留供旧数据展示
	CreatedAt      time.Time      `json:"created_at"`
}

type Asset struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Stage     string    `json:"stage"`
	Type      string    `json:"type"` // 域名/IP/服务/AI应用/APP/小程序...
	Value     string    `json:"value"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
	// v6.1.0（S1 修复方案②⑤⑳）：范围状态与目标归属——「登记线索」≠「测试授权」。
	// ScopeStatus: in_scope（有授权依据）/shadow_pending（待人工核实归属）/out_of_scope/
	// conditional（需再授权）/unknown（旧数据缺字段或缺省——fail-closed，不放行）。
	// ScopeEvidence 记录授权依据（授权清单/工单/批准记录 ID）；TargetRef 标注归属的原始目标行。
	// Metadata 承载 APP/小程序/云账号等类型化台账字段（禁存明文凭据，密钥只存 *_ref 指针）。
	TargetRef     string            `json:"target_ref,omitempty"`
	ScopeStatus   string            `json:"scope_status,omitempty"`
	ScopeEvidence string            `json:"scope_evidence,omitempty"`
	Source        string            `json:"source,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// EffectiveScope 资产范围状态生效值：空/未知一律 unknown（fail-closed，不放行）。
func (a *Asset) EffectiveScope() string {
	if a == nil || strings.TrimSpace(a.ScopeStatus) == "" {
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(a.ScopeStatus))
}

type TimelineEvent struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Stage     string    `json:"stage"`
	Event     string    `json:"event"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

type Approval struct {
	ID          string     `json:"id"`
	ProjectID   string     `json:"project_id"`
	Stage       string     `json:"stage"`
	Action      string     `json:"action"`           // 待批动作描述（含命令/文件）
	Risk        string     `json:"risk"`             // L1/L2
	Mode        string     `json:"mode"`             // 决策路径：manual（人工批准）/auto（策略自动批准）
	Status      string     `json:"status"`           // pending/approved/rejected/cancelled/expired
	Kind        string     `json:"kind,omitempty"`   // v6.0.0：scope_extension=授权扩展工单（批准即登记资产放行，scopeGate 白名单自动纳入）
	Target      string     `json:"target,omitempty"` // v6.0.0：scope_extension 工单的扩展目标（host/IP）
	Targets     []string   `json:"targets,omitempty"` // v8.4.0 方案v2 §2.9b：批量工单目标数组（Target=首目标兼容旧口径；批准逐目标登记）
	RequestedAt time.Time  `json:"requested_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	DecidedBy   string     `json:"decided_by,omitempty"` // web-operator / auto-policy / pre-approved(...)
	// v8.8.0 P0-03（方案 §4.2）：审批绑定具体动作——工单签发即记录 stage|action|risk 参数摘要、
	// 授权版本（范围+ROE+执行档快照）与有效期；变参=新摘要=新工单，授权版本变化或过期即失效。
	ActionDigest      string     `json:"action_digest,omitempty"`       // sha256 前 12 位（stage|action|risk）
	AuthVersion       string     `json:"auth_version,omitempty"`        // 授权版本快照（scope|roe_ack|profile）
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`          // 审批有效期（过期批准拒绝，状态置 expired）
	ExecutionCount    int        `json:"execution_count,omitempty"`     // 已消费次数（有限次数审批口径，默认单次）
	MaxExecutionCount int        `json:"max_execution_count,omitempty"` // 最大可执行次数（0=未限定）
}

// EvidenceRecord 证据链单条记录（对应贯穿线一：全程记录）。
type EvidenceRecord struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	Stage         string    `json:"stage"`
	Type          string    `json:"type"` // command/file/finding/approval/stage
	Input         string    `json:"input"`
	Output        string    `json:"output,omitempty"`
	Risk          string    `json:"risk,omitempty"`
	ApprovedBy    string    `json:"approved_by,omitempty"` // auto / 人工ID / permit-gate
	CorrelationID string    `json:"correlation_id,omitempty"` // v10.0.2（P1-03）：动作全链路关联标识
	ExitCode      int       `json:"exit_code,omitempty"`
	DurationMs    int64     `json:"duration_ms,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Subtask 阶段内子任务（PentAGI task/subtask 双层模型移植）：
// 阶段头把当阶段工作拆解为可跟踪的子任务清单，进度可查可回填。
type Subtask struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Stage       string    `json:"stage"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail,omitempty"`
	Status      string    `json:"status"` // created/running/waiting/finished/failed
	Fingerprint string    `json:"fingerprint,omitempty"` // v8.8.0（方案 §8.4）：任务指纹——归一化任务身份哈希，活跃任务判重（stage 无关）
	DependsOn   []string  `json:"depends_on,omitempty"` // v8.9.1（方案 §8.2/§10.4 Preconditions）：前置子任务 id——依赖未满足不得开始执行（update_subtask running 门强制）
	Result      string    `json:"result,omitempty"`
	Priority    int       `json:"priority,omitempty"`     // v5.3.2 P1-5：覆盖缺口/风险/证据自调优先级（1=最高，引擎重排，id 稳定）
	PriorityWhy string    `json:"priority_why,omitempty"` // 排序依据（覆盖缺口/高危动作/证据缺口…供头引用）
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ArchivedAt  time.Time `json:"archived_at,omitempty"` // v7.4.3 归档时间（plan_subtasks 全量重建前的旧计划件，非零=已归档）
}

// AskRecord 向人提问（PentAGI ask_user 屏障移植）：阶段/对话执行中挂起等待人工回答，全量留痕。
type AskRecord struct {
	ID         string     `json:"id"`
	ProjectID  string     `json:"project_id"`
	Stage      string     `json:"stage"`
	Question   string     `json:"question"`
	Answer     string     `json:"answer,omitempty"`
	Status     string     `json:"status"` // pending/answered/cancelled
	CreatedAt  time.Time  `json:"created_at"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	AnsweredBy string     `json:"answered_by,omitempty"`
	// v5.6.0：提问类型（空=普通问答；"credential"=凭据专用通道——回答不落明文，
	// 引擎拦截原文写入加密凭据仓库，Answer 只保留掩码摘要）。
	Kind string `json:"kind,omitempty"`
}

// FactRecord v3.3.0 项目黑板（CyberStrikeAI pentest-blackboard 移植）：跨阶段可复用的结构化事实账本。
// confidence 三态：confirmed（有证据确证）/ tentative（线索待验证）/ deprecated（已排除/误报——
// 负结果同样落库，防止后续阶段重复试错）。同 project+key 幂等 upsert。
type FactRecord struct {
	ID         string    `json:"id"`
	ProjectID  string    `json:"project_id"`
	Stage      string    `json:"stage,omitempty"`
	Key        string    `json:"key"`             // 事实键（如 http://target:8080/login、svc.db.mysql.cred）
	Value      string    `json:"value"`           // 事实内容（含 primitive:READ/WRITE/EXEC/SSRF/SQLI/AUTHZ/CRED 原语标注）
	Confidence string    `json:"confidence"`      // confirmed/tentative/deprecated
	Links      []string  `json:"links,omitempty"` // 关联事实键/发现 ID（凑链图边）
	Note       string    `json:"note,omitempty"`  // 证据摘要/排除原因
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// LessonRecord v3.4.0 组织级教训库（BoxPwnr 失败后分析注入的跨项目版）：
// 项目收口时的通用经验/教训——**必须脱敏**（不含目标域名/IP/单位/凭据），
// 引擎写入前做合规校验，跨项目注入上下文供后续任务避免重复踩坑。
type LessonRecord struct {
	ID   string `json:"id"`
	Text string `json:"text"`           // 一句话教训（脱敏）
	Tags string `json:"tags,omitempty"` // 类别标签（如 方法论,工具,风控）
	// v4.6 E5/K2 结构化字段：教训可按行为类/技术栈检索注入（替代按目标名检索失配——
	// 审计实证：某历史任务未检索到同日另一任务的行为类教训（教训检索时序缺口））。
	BehaviorClass string    `json:"behavior_class,omitempty"` // rate-limited/js-challenge-waf/closed-site/appliance-mgmt/…
	Stack         string    `json:"stack,omitempty"`          // php/aspnet/domino/spring/…
	SampleSize    string    `json:"sample_size,omitempty"`    // 证据强度（如 "3 样本" / "单次实验"）
	ValidScope    string    `json:"valid_scope,omitempty"`    // 适用范围（如 "rate-limited 类通用" / "仅该 WAF 版本"）
	CreatedAt     time.Time `json:"created_at"`
}

// LootRecord v3.3.0 战利品库（BoxPwnr flag 库 + EVA verification 思想）：
// 凭据/票据/flag/hash 只登记掩码摘要与来源位置，不存明文（与 S5「凭据只登记摘要」纪律一致）。
type LootRecord struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Stage     string    `json:"stage,omitempty"`
	Type      string    `json:"type"`     // credential/flag/hash/token/cookie/key/session
	Target    string    `json:"target"`   // 归属目标（主机/服务/账号）
	Masked    string    `json:"masked"`   // 掩码摘要（如 adm***23 / NTLM:32d***a1）
	Source    string    `json:"source"`   // 来源（路径/接口/转储位置）
	Verified  string    `json:"verified"` // unverified/verified/invalid
	CreatedAt time.Time `json:"created_at"`
}

// ---------- Store ----------

type Store struct {
	db *bolt.DB
	// v8.4.0 方案v2 §3.5：项目级只读列表投影缓存——治理门逐命令消费（scopeGate/shadow 门
	// 每命令两次 ListAssets；被拦命令再扫 evidence/approvals/timeline 全桶），原实现每次
	// 全桶 ForEach+逐条 JSON 反序列化（实测 74 项目库单条被拦命令 ~380ms、放行 ~14ms，
	// 成本随全平台数据量线性增长）。写侧 bumpEpoch 按（项目,桶）精确失效；缓存切片为
	// 只读共享，调用方不得修改。DeleteProject 清除条目。
	cacheMu   sync.Mutex
	listCache map[string]map[string]*projListCacheEntry // projectID → bucket → 缓存条目
	listEpoch map[string]map[string]int64               // projectID → bucket → 桶代数（写侧自增）
}

// Open 打开（必要时创建）数据库；dbPath 位于项目工作区根目录。
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dataDir, "jiutouniao.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketProjects, bucketFindings, bucketAssets, bucketTimeline, bucketApprovals, bucketEvidence, bucketCoverage, bucketUsage, bucketUsageCalls, bucketSettings, bucketChats, bucketStream, bucketStreamArchive, bucketSubtasks, bucketSubtaskArchive, bucketAsks, bucketFacts, bucketLoot, bucketLessons, bucketVTs, bucketCredentials, bucketReceipts, bucketCandidates, bucketAutonomy, bucketCards, bucketIdentities, bucketRTTasks, bucketAttackGraph, bucketEndpoints, bucketAuditEvents, bucketTaskGraphs, bucketPermits} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, listCache: map[string]map[string]*projListCacheEntry{}, listEpoch: map[string]map[string]int64{}}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// bumpEpoch v8.4.0 方案v2 §3.5：写侧按（项目,桶）失效缓存——精确失效，无关桶/无关项目不受影响。
func (s *Store) bumpEpoch(projectID, bucket string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.listEpoch[projectID] == nil {
		s.listEpoch[projectID] = map[string]int64{}
	}
	// 桶级自增：缓存条目记录构建时计数值，bump 后计数值前移 → 等值校验失效 → 重建
	s.listEpoch[projectID][bucket]++
}

// projListCacheEntry 缓存条目：数据 + 构建时桶代数。
type projListCacheEntry struct {
	data  any
	epoch int64
}

// listCached 泛型缓存读取：命中且桶代数与构建时一致 → 直接返回缓存切片；否则 fetch 重建。
// 复核 I3（CAS 安装）：fetch 在锁外执行（bolt View 可见写事务提交前旧快照），安装前校验
// 桶代数与 fetch 起点一致——期间发生写则放弃安装（本次调用方直读重建结果，不落缓存），
// 杜绝「读旧-装新」把脏数据标成新。
// 返回切片为只读共享（调用方不得修改），与 ListXxx 全量扫描结果同构。
func listCached[T any](s *Store, projectID, bucket string, fetch func() ([]*T, error)) ([]*T, error) {
	s.cacheMu.Lock()
	if s.listCache[projectID] == nil {
		s.listCache[projectID] = map[string]*projListCacheEntry{}
	}
	if ent, ok := s.listCache[projectID][bucket]; ok {
		if v, ok2 := ent.data.([]*T); ok2 && ent.epoch == s.listEpoch[projectID][bucket] {
			s.cacheMu.Unlock()
			return v, nil
		}
	}
	fetchEpoch := s.listEpoch[projectID][bucket]
	s.cacheMu.Unlock()
	out, err := fetch()
	if err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.listCache[projectID] == nil {
		s.listCache[projectID] = map[string]*projListCacheEntry{}
	}
	if s.listEpoch[projectID][bucket] == fetchEpoch { // CAS：期间无写才安装
		s.listCache[projectID][bucket] = &projListCacheEntry{data: out, epoch: fetchEpoch}
	}
	return out, nil
}

// ListAssetsCached / ListApprovalsCached / ListEvidenceCached / ListTimelineCached /
// ListFindingsCached v8.4.0（方案 v2 §3.5）：治理门逐命令热路径的投影缓存变体——
// 语义与对应 ListXxx 全量扫描一致（含排序），数据由写侧失效保证新鲜。
func (s *Store) ListAssetsCached(projectID string) ([]*Asset, error) {
	return listCached(s, projectID, "assets", func() ([]*Asset, error) { return s.ListAssets(projectID) })
}

func (s *Store) ListApprovalsCached(projectID string) ([]*Approval, error) {
	return listCached(s, projectID, "approvals", func() ([]*Approval, error) { return s.ListApprovals(projectID) })
}

func (s *Store) ListEvidenceCached(projectID string) ([]*EvidenceRecord, error) {
	return listCached(s, projectID, "evidence", func() ([]*EvidenceRecord, error) { return s.ListEvidence(projectID) })
}

func (s *Store) ListTimelineCached(projectID string) ([]*TimelineEvent, error) {
	return listCached(s, projectID, "timeline", func() ([]*TimelineEvent, error) { return s.ListTimeline(projectID) })
}

func (s *Store) ListFindingsCached(projectID string) ([]*Finding, error) {
	return listCached(s, projectID, "findings", func() ([]*Finding, error) { return s.ListFindings(projectID) })
}

func newID(prefix string) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, strings.ToUpper(hex.EncodeToString(b)))
}

func putJSON(tx *bolt.Tx, bucket []byte, key string, v any) error {
	b := tx.Bucket(bucket)
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), raw)
}

func getJSON(tx *bolt.Tx, bucket []byte, key string, v any) error {
	raw := tx.Bucket(bucket).Get([]byte(key))
	if raw == nil {
		return fmt.Errorf("记录不存在")
	}
	return json.Unmarshal(raw, v)
}

// ---------- 项目 ----------

func (s *Store) CreateProject(p *Project) error {
	p.ID = newID("JT")
	p.CreatedAt = time.Now()
	// v5.3.1/v8.0.0：执行档缺省 production_safe（缺省收紧）；redteam 与旧 isolated_lab 声明保留
	//（引擎读侧等价映射 isolated_lab→redteam）
	if p.ExecutionProfile != "redteam" && p.ExecutionProfile != "isolated_lab" {
		p.ExecutionProfile = "production_safe"
	}
	// v6.0.0：预批准档缺省 none（fail-closed——空/无效值一律回退人工审批，绝不静默放行）
	p.PreApproved = NormalizePreApproved(p.PreApproved)
	if p.StageStates == nil {
		p.StageStates = map[string]*StageState{}
	}
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketProjects, p.ID, p) })
}

// PreApprovedCategories v6.0.0：预批准类别白名单（"all"=全通过，天然覆盖提权/横向及后续新增类别）。
var preApprovedValid = map[string]bool{"privesc": true, "lateral": true, "persistence": true}

// NormalizePreApproved 归一化预批准档：none（默认）/all/类别逗号列表；无效项剔除，全无效回 none。
func NormalizePreApproved(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "none" {
		return "none"
	}
	if v == "all" {
		return "all"
	}
	out := []string{}
	for _, c := range strings.Split(v, ",") {
		c = strings.TrimSpace(c)
		if preApprovedValid[c] {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

func (s *Store) SaveProject(p *Project) error {
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketProjects, p.ID, p) })
}

func (s *Store) GetProject(id string) (*Project, error) {
	var p Project
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketProjects, id, &p) })
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListProjects() ([]*Project, error) {
	var out []*Project
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketProjects).ForEach(func(_, v []byte) error {
			var p Project
			if err := json.Unmarshal(v, &p); err == nil {
				out = append(out, &p)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// DeleteProject v5.3.5：彻底删除项目——主记录 + 全部项目作用域记录（发现/资产/时间线/审批/
// 证据/覆盖/用量/会话/执行流/子任务/提问/黑板/战利品/验证队列）+ 键前缀作用域桶（coverage=ID\x00、
// stream=ID|seq）。组织级桶（lessons=跨项目教训库、settings=全局设置）不触碰。
func (s *Store) DeleteProject(id string) error {
	// v8.4.0 §3.5：项目删除同步清除投影缓存条目（防泄漏与幽灵数据）
	s.cacheMu.Lock()
	delete(s.listCache, id)
	delete(s.listEpoch, id)
	s.cacheMu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		pb := tx.Bucket(bucketProjects)
		if pb.Get([]byte(id)) == nil {
			return fmt.Errorf("记录不存在")
		}
		pb.Delete([]byte(id))
		tx.Bucket(bucketUsage).Delete([]byte(id))
		tx.Bucket(bucketChats).Delete([]byte(id))
		// 键前缀作用域桶：coverage（ID\x00...）与 stream（ID|seq）
		for _, spec := range []struct {
			bkt    *bolt.Bucket
			prefix string
		}{{tx.Bucket(bucketCoverage), id + "\x00"}, {tx.Bucket(bucketStream), id + "|"}, {tx.Bucket(bucketStreamArchive), id + "|"}} {
			if spec.bkt == nil {
				continue
			}
			var keys [][]byte
			c := spec.bkt.Cursor()
			for k, _ := c.First(); k != nil; k, _ = c.Next() {
				if strings.HasPrefix(string(k), spec.prefix) {
					keys = append(keys, append([]byte{}, k...))
				}
			}
			for _, k := range keys {
				spec.bkt.Delete(k)
			}
		}
		// 记录体含 project_id 字段的桶（key=记录 ID，需解 JSON 判归属）
		type owner struct {
			ProjectID string `json:"project_id"`
		}
		for _, b := range [][]byte{bucketFindings, bucketAssets, bucketTimeline, bucketApprovals,
			bucketEvidence, bucketSubtasks, bucketSubtaskArchive, bucketAsks, bucketFacts, bucketLoot, bucketVTs,
			bucketCredentials, bucketReceipts, bucketIdentities, bucketRTTasks, bucketEndpoints, bucketAuditEvents, bucketAttackGraph} {
			bkt := tx.Bucket(b)
			if bkt == nil {
				continue
			}
			var keys [][]byte
			c := bkt.Cursor()
			for k, v := c.First(); k != nil; k, v = c.Next() {
				var r owner
				if json.Unmarshal(v, &r) == nil && r.ProjectID == id {
					keys = append(keys, append([]byte{}, k...))
				}
			}
			for _, k := range keys {
				bkt.Delete(k)
			}
		}
		return nil
	})
}

// ---------- 发现 / 资产 / 时间线 ----------

// s8Closed v8.4.0 方案v2 §2.1：项目 S8 阶段是否已收口（post_closure 标记判定依据）。
func (s *Store) s8Closed(projectID string) bool {
	var p Project
	if err := s.db.View(func(tx *bolt.Tx) error {
		return getJSON(tx, bucketProjects, projectID, &p)
	}); err != nil {
		return false
	}
	st, ok := p.StageStates["s8"]
	return ok && st.Status == "done"
}

// notePostClosure v8.4.0 方案v2 §2.1：S8 收口后写入的记录打标记 + 时间线留痕
// （报告-账本回写机制：补测轮产出必须回流报告，禁止账本与报告两套事实）。
func (s *Store) notePostClosure(projectID, kind, ref string) {
	_, _ = s.AddTimeline(&TimelineEvent{ProjectID: projectID, Stage: "s8",
		Event: "🧾 S8 收口后新增/修订" + kind + " " + ref + " —— 报告须增补（report_version 递增并在「报告增补记录」节列出条目）",
		Detail: "post_closure 自动标记（报告-账本回写机制）"})
}

func (s *Store) AddFinding(f *Finding) (string, error) {
	// v4.6 B1 入口判重：归一化标题（小写/全角转半角/去空白）完全一致 → 拒绝并指认已有条目。
	// 审计实证（某历史任务两条同题双记入库）——同根因合并在登记层完成，
	// 不留给收口门兜底（收口门只拦 24 字符前缀近似，入口层拦全等）。
	if dup := s.findDuplicateFinding(f.ProjectID, f.Title); dup != "" {
		return "", fmt.Errorf("疑似重复发现：与已有 %s 归一化标题完全一致——同根因请合并（在 detail 引用原 id 补充增量信息），确为独立发现请改写标题以区分位置/参数", dup)
	}
	f.ID = newID("F")
	f.CreatedAt = time.Now()
	if s.s8Closed(f.ProjectID) {
		f.PostClosure = true
		f.PostClosureRef = f.Stage // 复核 H3：post_closure_round=写入方 stage
		s.notePostClosure(f.ProjectID, "发现", f.ID)
	}
	defer s.bumpEpoch(f.ProjectID, "findings") // v8.4.0 §3.5
	return f.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketFindings, f.ID, f) })
}

// normFindingTitle v4.6 B1：归一化标题（小写/全角转半角/去空白）。与 orchestrator s8 双记拦截口径一致。
func normFindingTitle(t string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(t) {
		if r >= 0xFF00 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if r != ' ' && r != '\t' && r != '　' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Store) findDuplicateFinding(projectID, title string) string {
	key := normFindingTitle(title)
	if key == "" {
		return ""
	}
	dup := ""
	_ = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketFindings).ForEach(func(_, v []byte) error {
			if dup != "" {
				return nil
			}
			var f Finding
			if json.Unmarshal(v, &f) == nil && f.ProjectID == projectID && normFindingTitle(f.Title) == key {
				dup = f.ID
			}
			return nil
		})
	})
	return dup
}

// UpdateFinding v4.4：发现更新（反思门判据抽查降级用——确证未引判据 → 疑似+补证提示）。
// v8.4.0 方案v2 §2.1：S8 收口后修订自动保留/置位 post_closure 标记（影响升级传播——
// 报告旧叙述与账本不一致时由 S8 反向对账门拦截要求增补），并留痕。
func (s *Store) UpdateFinding(f *Finding) error {
	if !f.PostClosure && f.ProjectID != "" && s.s8Closed(f.ProjectID) {
		f.PostClosure = true
		if f.PostClosureRef == "" {
			f.PostClosureRef = f.Stage // 复核 H3
		}
		s.notePostClosure(f.ProjectID, "发现修订", f.ID)
	}
	defer s.bumpEpoch(f.ProjectID, "findings") // v8.4.0 §3.5
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketFindings, f.ID, f) })
}

func (s *Store) AddAsset(a *Asset) (string, error) {
	a.ID = newID("A")
	a.CreatedAt = time.Now()
	if err := s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAssets, a.ID, a) }); err != nil {
		return a.ID, err
	}
	s.bumpEpoch(a.ProjectID, "assets") // v8.4.0 §3.5
	return a.ID, nil
}

// GetAsset v6.1.0（S1 修复方案②）：按 ID 取资产（update_asset 范围状态流转用）。
func (s *Store) GetAsset(projectID, assetID string) (*Asset, error) {
	var out *Asset
	err := s.db.View(func(tx *bolt.Tx) error {
		var rec Asset
		if err := json.Unmarshal(tx.Bucket(bucketAssets).Get([]byte(assetID)), &rec); err != nil {
			return err
		}
		if rec.ID == "" || rec.ProjectID != projectID {
			return fmt.Errorf("资产不存在或不属于该项目")
		}
		out = &rec
		return nil
	})
	return out, err
}

// UpdateAsset v6.1.0（S1 修复方案②）：范围状态流转持久化（人工确认后 shadow_pending→in_scope）。
func (s *Store) UpdateAsset(a *Asset) error {
	if err := s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAssets, a.ID, a) }); err != nil {
		return err
	}
	s.bumpEpoch(a.ProjectID, "assets") // v8.4.0 §3.5
	return nil
}

func (s *Store) AddTimeline(t *TimelineEvent) (string, error) {
	defer s.bumpEpoch(t.ProjectID, "timeline") // v8.4.0 §3.5
	t.ID = newID("T")
	t.CreatedAt = time.Now()
	return t.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketTimeline, t.ID, t) })
}

func listBy[T any](s *Store, bucket []byte, projectID string) ([]*T, error) {
	out := []*T{} // 非 nil：序列化为 [] 而非 null，避免前端读 .length 崩溃
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).ForEach(func(_, v []byte) error {
			var rec T
			if err := json.Unmarshal(v, &rec); err == nil {
				if getProjectID(rec) == projectID {
					out = append(out, &rec)
				}
			}
			return nil
		})
	})
	return out, err
}

// 通过字段名取 project_id（避免为每个类型写重复遍历）。
func getProjectID(rec any) string {
	switch r := rec.(type) {
	case Finding:
		return r.ProjectID
	case *Finding:
		return r.ProjectID
	case Asset:
		return r.ProjectID
	case *Asset:
		return r.ProjectID
	case TimelineEvent:
		return r.ProjectID
	case *TimelineEvent:
		return r.ProjectID
	case Approval:
		return r.ProjectID
	case *Approval:
		return r.ProjectID
	case EvidenceRecord:
		return r.ProjectID
	case *EvidenceRecord:
		return r.ProjectID
	case Subtask:
		return r.ProjectID
	case *Subtask:
		return r.ProjectID
	case AskRecord:
		return r.ProjectID
	case *AskRecord:
		return r.ProjectID
	case FactRecord: // v3.3.0
		return r.ProjectID
	case *FactRecord:
		return r.ProjectID
	case LootRecord:
		return r.ProjectID
	case *LootRecord:
		return r.ProjectID
	case VerificationTask: // v4.6 A2
		return r.ProjectID
	case *VerificationTask:
		return r.ProjectID
	case CredentialRecord: // v5.5.0 凭据仓库
		return r.ProjectID
	case *CredentialRecord:
		return r.ProjectID
	case IdentityRecord: // v8.9.0 身份台账
		return r.ProjectID
	case *IdentityRecord:
		return r.ProjectID
	case RedTeamTask: // v9.2.0 红队任务卡
		return r.ProjectID
	case *RedTeamTask:
		return r.ProjectID
	case AttackGraphRecord: // v9.5.0 攻击路径图
		return r.ProjectID
	case *AttackGraphRecord:
		return r.ProjectID
	case EndpointRecord: // v9.5.0 规范化端点
		return r.ProjectID
	case *EndpointRecord:
		return r.ProjectID
	case AuditEventRecord: // v9.5.0 审计事件
		return r.ProjectID
	case *AuditEventRecord:
		return r.ProjectID
	case PermitRecord: // v10.0.0 执行许可（Web 只读投影）
		return r.ProjectID
	case *PermitRecord:
		return r.ProjectID
	case ReceiptRecord: // v5.5.0 回执归档
		return r.ProjectID
	case *ReceiptRecord:
		return r.ProjectID
	case Candidate: // v6.0.1 P5 未定性候选
		return r.ProjectID
	case *Candidate:
		return r.ProjectID
	case AutonomyRecord: // v7.1.0 PAE 自主决策账本
		return r.ProjectID
	case *AutonomyRecord:
		return r.ProjectID
	case CardRecord: // v7.1.0 A2 执行卡状态机
		return r.ProjectID
	case *CardRecord:
		return r.ProjectID
	}
	return ""
}

func (s *Store) ListFindings(projectID string) ([]*Finding, error) {
	out, err := listBy[Finding](s, bucketFindings, projectID)
	sortFindings(out)
	return out, err
}

func sortFindings(fs []*Finding) {
	rank := map[string]int{"高": 0, "中": 1, "低": 2, "信息": 3}
	sort.Slice(fs, func(i, j int) bool {
		if rank[fs[i].Severity] != rank[fs[j].Severity] {
			return rank[fs[i].Severity] < rank[fs[j].Severity]
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

func (s *Store) ListAssets(projectID string) ([]*Asset, error) {
	out, err := listBy[Asset](s, bucketAssets, projectID)
	// v6.3.0（S3-⑧）：桶序→确定性排序——in_scope 优先（授权资产是威胁建模/批量清单的
	// 一等输入，shadow/unknown 资产只作线索），同档按登记时间倒序（最新登记在场）。
	// 原实现无排序，大项目资产被上下文块截断时 AI/凭据类资产可能随机丢失。
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := assetScopeRank(out[i].ScopeStatus), assetScopeRank(out[j].ScopeStatus)
		if pi != pj {
			return pi < pj
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, err
}

// assetScopeRank 范围状态排序权重：in_scope=0 → conditional=1 → 其余（shadow_pending/
// out_of_scope/unknown/空）=2（线索类资产靠后展示）。
func assetScopeRank(status string) int {
	switch status {
	case "in_scope":
		return 0
	case "conditional":
		return 1
	default:
		return 2
	}
}

func (s *Store) ListTimeline(projectID string) ([]*TimelineEvent, error) {
	out, err := listBy[TimelineEvent](s, bucketTimeline, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// ---------- 审批 ----------

func (s *Store) AddApproval(a *Approval) (string, error) {
	defer s.bumpEpoch(a.ProjectID, "approvals") // v8.4.0 §3.5
	a.ID = newID("AP")
	a.RequestedAt = time.Now()
	return a.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketApprovals, a.ID, a) })
}

func (s *Store) SaveApproval(a *Approval) error {
	if err := s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketApprovals, a.ID, a) }); err != nil {
		return err
	}
	s.bumpEpoch(a.ProjectID, "approvals") // v8.4.0 §3.5
	return nil
}

func (s *Store) GetApproval(id string) (*Approval, error) {
	var a Approval
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketApprovals, id, &a) })
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListApprovals(projectID string) ([]*Approval, error) {
	out, err := listBy[Approval](s, bucketApprovals, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.After(out[j].RequestedAt) })
	return out, err
}

// ---------- v7.1.0 自主决策账本（PAE：提议→裁决→结果全程留痕） ----------

func (s *Store) AddAutonomy(r *AutonomyRecord) (string, error) {
	r.ID = newID("PR")
	// v7.4.2 时序修复：CreatedAt 由调用方（提议/裁决时刻）设定，此处仅零值兜底——
	// 旧实现无条件覆盖导致账本 decided_at 早于 created_at（提议→裁决时序不成立）。
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	return r.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAutonomy, r.ID, r) })
}

func (s *Store) SaveAutonomy(r *AutonomyRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAutonomy, r.ID, r) })
}

func (s *Store) GetAutonomy(id string) (*AutonomyRecord, error) {
	var r AutonomyRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketAutonomy, id, &r) })
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListAutonomy(projectID string) ([]*AutonomyRecord, error) {
	out, err := listBy[AutonomyRecord](s, bucketAutonomy, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// AutonomyStats v7.1.0：自主决策效果统计（Web「自主决策」页顶部面板与 S8《自主决策复盘》章
// 与 autonomy.json 三处同源，禁手写）。转化率口径：outcome 非空的 approved 提议占比。
func (s *Store) AutonomyStats(projectID string) map[string]any {
	recs, err := s.ListAutonomy(projectID)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	byKind := map[string]map[string]int{}
	verdicts := map[string]int{}
	approved, approvedWithOutcome, escalations := 0, 0, 0
	for _, r := range recs {
		verdicts[r.Verdict]++
		if _, ok := byKind[r.Kind]; !ok {
			byKind[r.Kind] = map[string]int{}
		}
		byKind[r.Kind][r.Verdict]++
		if r.Verdict == "approved" || r.Verdict == "modified" {
			approved++
			if strings.TrimSpace(r.Outcome) != "" {
				approvedWithOutcome++
			}
		}
		lc := strings.ToLower(r.Reason)
		if strings.Contains(lc, "escalated") || strings.Contains(r.Reason, "升维") {
			escalations++
		}
	}
	conversion := 0.0
	if approved > 0 {
		conversion = float64(approvedWithOutcome) / float64(approved)
	}
	return map[string]any{
		"total":                 len(recs),
		"verdicts":              verdicts,
		"by_kind":               byKind,
		"approved":              approved,
		"approved_with_outcome": approvedWithOutcome,
		"conversion":            conversion,
		"escalations":           escalations,
		"note":                  "引擎统计（v7.1.0）——提议/裁决/结果全程留痕，本表为唯一事实来源，禁止手写",
	}
}

// ---------- v7.1.0 A2 执行卡状态机（P1-lite 投影账本） ----------

// UpsertCard 按 (project, stage, class, target) 幂等更新执行卡状态；不存在即建卡。
func (s *Store) UpsertCard(c *CardRecord) error {
	var existing *CardRecord
	_ = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCards).ForEach(func(_, v []byte) error {
			var r CardRecord
			if json.Unmarshal(v, &r) == nil && r.ProjectID == c.ProjectID && r.Stage == c.Stage && r.Class == c.Class && r.Target == c.Target {
				existing = &r
				return nil
			}
			return nil
		})
	})
	if existing != nil {
		existing.State = c.State
		if c.Outcome != "" {
			existing.Outcome = c.Outcome
		}
		if c.Evidence != "" {
			existing.Evidence = c.Evidence
		}
		existing.UpdatedAt = time.Now()
		return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCards, existing.ID, existing) })
	}
	c.ID = newID("EC")
	c.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCards, c.ID, c) })
}

func (s *Store) ListCards(projectID string) ([]*CardRecord, error) {
	return listBy[CardRecord](s, bucketCards, projectID)
}

// CardStats 五态统计（状态机直出——逐类对账表由此降级为只读投影）：
// tested=dispatched/evidence_linked/dispositioned；queued_vt=queued；blocked/deferred 按 outcome 归类。
func (s *Store) CardStats(projectID string) map[string]int {
	recs, _ := s.ListCards(projectID)
	out := map[string]int{"total": len(recs), "queued_vt": 0, "dispatched": 0, "evidence_linked": 0, "dispositioned": 0, "blocked": 0, "deferred": 0}
	for _, r := range recs {
		switch r.State {
		case "queued":
			out["queued_vt"]++
		case "dispatched":
			out["dispatched"]++
		case "evidence_linked":
			out["evidence_linked"]++
		case "dispositioned":
			out["dispositioned"]++
		}
		switch r.Outcome {
		case "waf_blocked":
			out["blocked"]++
		case "needs_follow_up", "skipped":
			out["deferred"]++
		}
	}
	return out
}

// ---------- 证据 ----------

func (s *Store) AddEvidence(e *EvidenceRecord) (string, error) {
	defer s.bumpEpoch(e.ProjectID, "evidence") // v8.4.0 §3.5
	e.ID = newID("EV")
	e.CreatedAt = time.Now()
	return e.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketEvidence, e.ID, e) })
}

func (s *Store) ListEvidence(projectID string) ([]*EvidenceRecord, error) {
	out, err := listBy[EvidenceRecord](s, bucketEvidence, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// ---------- 身份台账（v8.9.0 方案 §5.1 统一身份与凭证模型） ----------

// IdentityRecord 身份台账单条记录——方案 §5.1 Identity 模型的引擎侧落地：
// kind 承载能力层级（anonymous/authenticated/low_privilege/high_privilege/service），
// state 承载有效性（active/expired/invalid/revoked）；二者组合与方案 §5.1 七态一一对应
//（IdentityStateLabel 单一映射源）：ANONYMOUS/AUTHENTICATED/LOW_PRIVILEGE/HIGH_PRIVILEGE/
// SERVICE_IDENTITY = kind+active；EXPIRED/INVALID = state（过期时间到点自动降 EXPIRED）。
// 凭据以 credential_ref 引用（凭据仓库 cred- 记录），台账零明文。
type IdentityRecord struct {
	ID            string     `json:"id"` // idn- 前缀
	ProjectID     string     `json:"project_id"`
	Stage         string     `json:"stage"`
	Name          string     `json:"name"`                     // 身份名（与凭据 identity 口径同源）
	Kind          string     `json:"kind"`                     // anonymous/authenticated/low_privilege/high_privilege/service
	State         string     `json:"state"`                    // active/expired/invalid/revoked
	Role          string     `json:"role,omitempty"`           // 角色声明（应用侧角色名）
	Tenant        string     `json:"tenant,omitempty"`         // 租户/适用范围声明
	TargetRef     string     `json:"target_ref,omitempty"`     // 适用目标（多目标项目归属）
	Source        string     `json:"source,omitempty"`         // 来源：user-provided/registration/loot/derived/blackbox/oob
	AuthMethod    string     `json:"auth_method,omitempty"`    // 验证方式：bearer/cookie/basic/session/oauth/api-key
	CredentialRef string     `json:"credential_ref,omitempty"` // 凭据引用（cred-，非明文）
	EvidenceIDs   []string   `json:"evidence_ids,omitempty"`   // 获取/验证动作证据关联
	AcquiredAt    time.Time  `json:"acquired_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"` // 过期时间（到点自动降 EXPIRED）
	Note          string     `json:"note,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
	UpdatedBy     string     `json:"updated_by,omitempty"` // 状态流转留痕（状态机口径 §4.3）
}

// AddIdentity 新增身份台账记录。
func (s *Store) AddIdentity(i *IdentityRecord) (string, error) {
	defer s.bumpEpoch(i.ProjectID, "identity")
	i.ID = newID("idn")
	now := time.Now()
	if i.AcquiredAt.IsZero() {
		i.AcquiredAt = now
	}
	i.UpdatedAt = now
	return i.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketIdentities, i.ID, i) })
}

// UpsertIdentity 原地更新身份台账记录（状态流转/信息补全）。
func (s *Store) UpsertIdentity(i *IdentityRecord) error {
	defer s.bumpEpoch(i.ProjectID, "identity")
	i.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketIdentities, i.ID, i) })
}

// GetIdentity 取单条身份记录。
func (s *Store) GetIdentity(projectID, id string) (*IdentityRecord, error) {
	var out IdentityRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketIdentities, id, &out) })
	if err != nil {
		return nil, err
	}
	if out.ProjectID != projectID {
		return nil, fmt.Errorf("身份 %s 不属于项目 %s", id, projectID)
	}
	return &out, nil
}

// ListIdentities 项目全部身份台账记录（按获取时间升序）。
func (s *Store) ListIdentities(projectID string) ([]*IdentityRecord, error) {
	out, err := listBy[IdentityRecord](s, bucketIdentities, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].AcquiredAt.Before(out[j].AcquiredAt) })
	return out, err
}

// DB v9.4.0：底层 bolt 句柄访问器（供引擎包事务级原子操作——红队卡 CAS 扣减；
// 仅限同进程治理组件使用，模型/工具面不可达）。
func (s *Store) DB() *bolt.DB { return s.db }

// ---------- 红队授权任务卡（v9.2.0 方案 §6.3 红队任务链路治理） ----------

// RedTeamTask 红队授权任务卡——方案 §6.3：红队模式不等于关闭限制；持久化、横向路径和
// 高影响动作必须是显式的独立授权任务，不能因项目启用红队执行档就自动获得所有后续动作
// 的授权。卡结构化承载：类别×目标级授权×时间窗×最大影响×证据要求×停止条件×审批绑定
//（P0-03 参数摘要同款）。状态机：pending_approval（建卡待批）→ active（批准生效）→
// consumed/cancelled/expired（消费/撤销/过期）。
type RedTeamTask struct {
	ID           string     `json:"id"` // rt- 前缀
	ProjectID    string     `json:"project_id"`
	Stage        string     `json:"stage"`
	Category     string     `json:"category"`              // persistence/lateral/privesc/impact（四类高影响）
	Target       string     `json:"target"`                // 目标级授权（网段/主机/应用）
	ActionDigest string     `json:"action_digest,omitempty"` // 绑定动作参数摘要（P0-03 同款）
	TimeWindow   string     `json:"time_window,omitempty"` // 时间窗（§6.3）
	MaxImpact    string     `json:"max_impact,omitempty"`  // 最大影响上限（§6.3）
	EvidenceReq  string     `json:"evidence_req,omitempty"` // 证据要求（§6.3）
	StopCondition string    `json:"stop_condition,omitempty"` // 停止条件（§6.3）
	Reason       string     `json:"reason,omitempty"`
	Status       string     `json:"status"`                // pending_approval/active/consumed/cancelled
	ApprovalID   string     `json:"approval_id,omitempty"` // 绑定审批工单（批准→active 联动）
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`  // 过期时间（到期重新授权）
	// v9.4.0（方案 V1.0 §5.2/§5.3 精确授权）：以下字段全部参与执行校验，非仅展示
	NotBefore         *time.Time `json:"not_before,omitempty"`          // 时间窗起点（未到即拒）
	MaxImpactLevel    string     `json:"max_impact_level,omitempty"`    // 最大影响级别 readonly/probe/write/exec（从 max_impact 文本解析；空=未限制）
	AllowedActions    []string   `json:"allowed_actions,omitempty"`     // v9.7.0（方案 V1.1 §4.2）：允许动作白名单（从 allowed_actions 参数解析）
	MaxExecutionCount int        `json:"max_execution_count"`           // 执行次数配额（0 视为 1，默认单次）
	ConsumedCount     int        `json:"consumed_count"`                // 已消费次数（原子扣减）
	TaskID            string     `json:"task_id,omitempty"`             // 绑定任务 ID
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// AddRedTeamTask 新增红队任务卡（初始 pending_approval）。
func (s *Store) AddRedTeamTask(t *RedTeamTask) (string, error) {
	defer s.bumpEpoch(t.ProjectID, "rt_task")
	t.ID = newID("rt")
	now := time.Now()
	t.CreatedAt, t.UpdatedAt = now, now
	if t.Status == "" {
		t.Status = "pending_approval"
	}
	return t.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketRTTasks, t.ID, t) })
}

// UpsertRedTeamTask 原地更新任务卡（状态流转）。
func (s *Store) UpsertRedTeamTask(t *RedTeamTask) error {
	defer s.bumpEpoch(t.ProjectID, "rt_task")
	t.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketRTTasks, t.ID, t) })
}

// GetRedTeamTask 取单条任务卡。
func (s *Store) GetRedTeamTask(projectID, id string) (*RedTeamTask, error) {
	var out RedTeamTask
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketRTTasks, id, &out) })
	if err != nil {
		return nil, err
	}
	if out.ProjectID != projectID {
		return nil, fmt.Errorf("任务卡 %s 不属于项目 %s", id, projectID)
	}
	return &out, nil
}

// ListRedTeamTasks 项目全部任务卡（按创建时间升序）。
func (s *Store) ListRedTeamTasks(projectID string) ([]*RedTeamTask, error) {
	out, err := listBy[RedTeamTask](s, bucketRTTasks, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// ---------- 攻击路径图（v9.5.0 方案 V1.0 §8.1 领域模型） ----------

// AttackGraphRecord 攻击路径图——E4 产物：节点（资产/发现/身份）与边（原语解锁关系），
// 来源确证发现与证据引用；created_by_task 关联任务（全链路可追溯）。
type AttackGraphRecord struct {
	ID             string    `json:"id"` // ag- 前缀
	ProjectID      string    `json:"project_id"`
	Nodes          []AttackNode `json:"nodes"`
	Edges          []AttackEdge `json:"edges,omitempty"`
	SourceFindings []string     `json:"source_findings,omitempty"`
	CreatedByTask  string       `json:"created_by_task,omitempty"`
	CreatedAt      time.Time    `json:"created_at"`
}

// AttackNode 攻击图节点。
type AttackNode struct {
	ID       string `json:"id"`   // n- 前缀
	Kind     string `json:"kind"` // asset/finding/identity/impact
	Label    string `json:"label"`
}

// AttackEdge 攻击图边（v10.0.2 P0-06：每条边必须具有来源依据——
// Source=依据类型（finding-evidence），EvidenceRef=证据/发现标识，可追溯）。
type AttackEdge struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Kind        string `json:"kind"` // primitive-grant/auth-boundary/pivot
	Source      string `json:"source,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

// ---------- 规范领域模型（v9.5.0 方案 V1.0 §8.1 R6） ----------

// EndpointRecord 规范化端点实体（§8.2：可复用接口/页面/服务入口；与 CoverageCell
// 测试单元分离——覆盖单元引用 endpoint_id 而非字符串承载全部语义）。
type EndpointRecord struct {
	ID       string `json:"id"` // ep- 前缀
	ProjectID string `json:"project_id"`
	AssetID  string `json:"asset_id,omitempty"`
	Scheme   string `json:"scheme,omitempty"`
	Host     string `json:"host"`
	Port     string `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
	Method   string `json:"method,omitempty"`
	Status   string `json:"status"` // open/closed/blocked
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UpsertEndpointRecord 写入/更新规范化端点（host+path+method 归一键幂等）。
func (s *Store) UpsertEndpointRecord(e *EndpointRecord) (string, error) {
	defer s.bumpEpoch(e.ProjectID, "endpoint")
	// 归一键幂等：同 project+host+path+method 已存在则返回既有 ID
	existing, _ := s.ListEndpointRecords(e.ProjectID)
	key := normEPKey(e.Host, e.Path, e.Method)
	for _, x := range existing {
		if normEPKey(x.Host, x.Path, x.Method) == key {
			return x.ID, nil
		}
	}
	e.ID = newID("ep")
	now := time.Now()
	if e.Status == "" {
		e.Status = "open"
	}
	e.CreatedAt, e.UpdatedAt = now, now
	return e.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketEndpoints, e.ID, e) })
}

func normEPKey(host, path, method string) string {
	return host + "|" + path + "|" + method
}

// ListEndpointRecords 项目端点清单。
func (s *Store) ListEndpointRecords(projectID string) ([]*EndpointRecord, error) {
	out, err := listBy[EndpointRecord](s, bucketEndpoints, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// AuditEventRecord 统一审计事件（§8.4：追加写入；关联 ID 贯通 project/task/engine/action；
// 决策/原因码/策略版本——全链路可从报告反查）。
type AuditEventRecord struct {
	ID            string    `json:"id"` // ae- 前缀
	ProjectID     string    `json:"project_id"`
	TaskID        string    `json:"task_id,omitempty"`
	EngineID      string    `json:"engine_id,omitempty"`
	ActionID      string    `json:"action_id,omitempty"`
	Action        string    `json:"action,omitempty"`
	Decision      string    `json:"decision,omitempty"`       // ALLOW/DENY/WAIT_APPROVAL/STATE_CHANGE
	ReasonCode    string    `json:"reason_code,omitempty"`
	PolicyVersion string    `json:"policy_version,omitempty"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	Actor         string    `json:"actor,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// AddAuditEvent 追加审计事件（写侧单一入口；不提供修改接口——追加不可变语义）。
func (s *Store) AddAuditEvent(e *AuditEventRecord) (string, error) {
	defer s.bumpEpoch(e.ProjectID, "audit_event")
	e.ID = newID("ae")
	e.CreatedAt = time.Now()
	return e.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAuditEvents, e.ID, e) })
}

// ListAuditEvents 项目审计事件清单（按时间升序）。
func (s *Store) ListAuditEvents(projectID string) ([]*AuditEventRecord, error) {
	out, err := listBy[AuditEventRecord](s, bucketAuditEvents, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// ---------- 执行许可（v9.7.0 方案 V1.1 §3.4） ----------

// PermitRecord 执行许可：PEP 批准后签发、执行器消费的凭据（摘要/审批/时效/单次）。
type PermitRecord struct {
	PermitID        string    `json:"permit_id"` // pm- 前缀
	ProjectID       string    `json:"project_id"`
	Stage           string    `json:"stage"`
	ApprovalID      string    `json:"approval_id"`
	ActionDigest    string    `json:"action_digest"` // v10.0.2（P0-01）：完整 SHA-256（64 hex）
	Risk            string    `json:"risk"`
	TaskID          string    `json:"task_id,omitempty"`          // v10.0.2（P0-01）：动作任务绑定
	CorrelationID   string    `json:"correlation_id,omitempty"`   // v10.0.2（P1-03）：全链路关联标识
	ActionID        string    `json:"action_id,omitempty"`        // v10.0.2（P0-01）：动作标识绑定
	ScopeROEVersion string    `json:"scope_roe_version,omitempty"` // v10.0.2（P0-01）：授权版本快照（变化即拒绝消费）
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	MaxExecutions   int       `json:"max_executions"`
	ConsumedCount   int       `json:"consumed_count"`
	Status          string    `json:"status"` // active/consumed/expired/revoked
}

// GetPermit 读取单条许可。
func (s *Store) GetPermit(id string) (*PermitRecord, error) {
	var out PermitRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketPermits, id, &out) })
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPermits 项目许可清单（v10.0.0 Web 只读投影；签发序倒序——最新签发在前）。
func (s *Store) ListPermits(projectID string) ([]*PermitRecord, error) {
	out, err := listBy[PermitRecord](s, bucketPermits, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out, err
}

// ---------- 任务图快照（v9.6.0 方案 V1.0 §7.4 P0-05 调度状态持久化） ----------

// TaskGraphSnapshot 任务图持久化快照（project|stage 一张图；恢复时重建调度状态）。
type TaskGraphSnapshot struct {
	ProjectID string          `json:"project_id"`
	Stage     string          `json:"stage"`
	Nodes     []GraphNodeSnapshot `json:"nodes"`
	SavedAt   time.Time       `json:"saved_at"`
}

// GraphNodeSnapshot 单节点快照（含租约——恢复后过期租约扫描置回可领取）。
type GraphNodeSnapshot struct {
	ID          string     `json:"id"`
	DependsOn   []string   `json:"depends_on,omitempty"`
	State       int        `json:"state"`
	IdentityKey string     `json:"identity_key,omitempty"`
	LeaseOwner  string     `json:"lease_owner,omitempty"`
	LeaseUntil  *time.Time `json:"lease_until,omitempty"`
	Attempt     int        `json:"attempt,omitempty"` // v10.0.2（P0-07）：重试/执行次数（崩溃恢复与退避依据）
	Labels      map[string]string `json:"labels,omitempty"`
}

// SaveTaskGraphSnapshot 保存任务图快照（project+stage 覆盖写）。
func (s *Store) SaveTaskGraphSnapshot(snap *TaskGraphSnapshot) error {
	key := snap.ProjectID + "|" + snap.Stage
	snap.SavedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketTaskGraphs, key, snap) })
}

// LoadTaskGraphSnapshot 读取任务图快照（无快照返回 nil）。
func (s *Store) LoadTaskGraphSnapshot(projectID, stage string) (*TaskGraphSnapshot, error) {
	var out TaskGraphSnapshot
	key := projectID + "|" + stage
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketTaskGraphs, key, &out) })
	if err != nil {
		return nil, nil // 无快照不视为错误
	}
	return &out, nil
}

// AddAttackGraph 新增攻击路径图。
func (s *Store) AddAttackGraph(g *AttackGraphRecord) (string, error) {
	defer s.bumpEpoch(g.ProjectID, "attack_graph")
	g.ID = newID("ag")
	g.CreatedAt = time.Now()
	return g.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAttackGraph, g.ID, g) })
}

// ListAttackGraphs 项目全部攻击路径图（按创建时间升序）。
func (s *Store) ListAttackGraphs(projectID string) ([]*AttackGraphRecord, error) {
	out, err := listBy[AttackGraphRecord](s, bucketAttackGraph, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// ---------- 覆盖度账本（移植自 strix outcome 枚举 + PentesterFlow 三元组矩阵） ----------

// CoverageEntry 覆盖矩阵单元：键 = (Endpoint, Param, VulnClass)，重复写入原地更新。
type CoverageEntry struct {
	ProjectID string `json:"project_id"`
	Stage     string `json:"stage"`
	Endpoint  string `json:"endpoint"`   // 如 "GET /api/user"；无 HTTP 语境时填资产/目标
	Param     string `json:"param"`      // 参数名，可空
	VulnClass string `json:"vuln_class"` // 漏洞类：注入/XSS/越权/认证/SSRF/LLM01提示注入...
	Status    string `json:"status"`     // vulnerable/no_issue_found/ruled_out/waf_blocked/skipped/needs_follow_up
	Notes     string `json:"notes"`      // 证据摘要（ruled_out/needs_follow_up 必填）
	// v4.6 E3 负结果语义：negative_valid（有有效请求/响应原文支撑的真阴性）/
	// undetermined_timeout（超时未定性）/ blocked_ratelimit / blocked_waf / not_tested。
	// 前两类之外的状态值不得支撑 ruled_out/no_issue_found 终态（orchestrator 强制）。
	ObservedResult string `json:"observed_result,omitempty"`
	Depth          string `json:"depth,omitempty"` // v7.0.0 深度阶梯 D0-D4（盲态类真阴性终态门槛=D2 差分对照 + OOB 通道健康）
	// v7.9.0 G1（docs/优化方案_多目标全覆盖与反幻觉能力总案 §一）：category 由引擎按
	// vuln_class 白名单映射写入（CategoryForVulnClass 单一事实源），禁止模型事后归类——
	// 「资产测绘 74 实为 55」类手切统计错误（H1）从源头消灭。
	Category string `json:"category,omitempty"` // asset/foothold/persist/vuln/T
	// v7.9.0 G1：多目标条目显式目标归属（update_coverage targets 参数；空=按 endpoint 提取单目标）——
	// 分目标统计从「机械不可复现」（H3）变为 targets[] 优先、endpoint 词边界归因兜底的确定性函数。
	Targets   []string  `json:"targets,omitempty"`
	// v8.5.0 G1/P0-4：结构化类声明（模型显式携带、引擎白名单校验）——P1-8 结构化类判定与
	// P2-12 深度门槛矩阵的结构化事实源；空=旧数据（回退关键字兼容路径）。
	Classes []string `json:"classes,omitempty"`
	// v8.5.0 S4/P2-11：规范假设账（family/result/evidence_ref 数组的 JSON 落库）——
	// 假设密度门的分子来源与报告假设覆盖统计的事实源。
	HypothesesJSON string    `json:"hypotheses,omitempty"`
	// v8.5.0 终审 I-2：探测失败台账（UTC 日期序列，仅 undetermined_timeout/blocked_ratelimit
	// 观测按日累积、合并追加不覆盖；通道阻断不产生台账）——主机免测跨时点举证的结构化事实源，
	// 修复「同键合并覆盖 ObservedResult 后通道失败日借 FirstSeen 充当免测窗口」的口径漏洞。
	ProbeFailDays []string `json:"probe_fail_days,omitempty"`
	// v8.9.0（方案 §5.2 覆盖维度 身份维）：身份台账引用（idn- 前缀或 anonymous）——
	// 灰盒身份矩阵（身份×端点授权观测）的覆盖单元身份维事实源；空=未按身份区分（匿名面/通用单元）。
	IdentityRef string `json:"identity_ref,omitempty"`
	Count         int       `json:"count"` // 该单元测试次数
	// v8.4.0 方案v2 §2.1：S8 收口后新增/更新自动置位——S8 统计口径漂移与报告增补的结构化事实源
	// 复核 H3：post_closure_round 来源标记（值=写入方 stage）
	PostClosure    bool      `json:"post_closure,omitempty"`
	PostClosureRef string    `json:"post_closure_ref,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// CategoryForVulnClass v7.9.0 G1：vuln_class → category 白名单映射（引擎写侧单一事实源，
// 与 tools-extra/gen-selfcheck.py 离线核验器同源对照）。归类口径与优化方案 §0.1 一致：
// 资产测绘→asset / 后渗透与横向→foothold / T 条目归宿→T / 持久化→persist / 其余→vuln。
func CategoryForVulnClass(vc string) string {
	c := strings.TrimSpace(vc)
	switch {
	case strings.HasPrefix(c, "资产测绘"):
		return "asset"
	case strings.HasPrefix(c, "后渗透"):
		return "foothold"
	case strings.Contains(c, "条目归宿"):
		return "T"
	case strings.HasPrefix(c, "持久化"):
		return "persist"
	default:
		return "vuln"
	}
}

// normCoverageEndpoint v4.6 V6：覆盖单元键归一化——去 scheme 前缀（http:// / https://）、
// 去首尾空白与结尾斜杠。审计实证（某历史任务：`www.` 与 `https://www.` 两键并存产生 9 个僵尸
// needs_follow_up，真实盲区被高估 9 倍）：键计算一律用归一化形态，展示保留首见原文。
// NowFunc v8.5.0 终审 I-2：时间源（UTC 台账日期取用；测试可注入固定时钟）。
var NowFunc = time.Now

// isProbeFailObserved v8.5.0 终审 I-2：观测是否为真实探测失败（台账入账口径）——
// 通道阻断（channel_blocked）不属真实探测失败，不得充当跨时点免测窗口。
func isProbeFailObserved(observed string) bool {
	return observed == "undetermined_timeout" || observed == "blocked_ratelimit"
}

func normCoverageEndpoint(ep string) string {	e := strings.TrimSpace(ep)
	e = strings.TrimPrefix(e, "https://")
	e = strings.TrimPrefix(e, "http://")
	e = strings.TrimSuffix(e, "/")
	return e
}

// UpsertCoverage 原地更新覆盖矩阵单元；返回该条记录。
// NormCoverageEndpoint v4.6：导出给引擎门禁复用（s7 僵尸 NF 检测）。
func NormCoverageEndpoint(ep string) string { return normCoverageEndpoint(ep) }

func (s *Store) UpsertCoverage(c *CoverageEntry) (*CoverageEntry, error) {
	key := strings.Join([]string{c.ProjectID, normCoverageEndpoint(c.Endpoint), c.Param, c.VulnClass}, "\x00")
	// v8.4.0 方案v2 §2.1：S8 收口后写入的覆盖单元自动打 post_closure 标记
	postClosure := s.s8Closed(c.ProjectID)
	if postClosure {
		c.PostClosure = true
		c.PostClosureRef = c.Stage // 复核 H3
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCoverage)
		if raw := b.Get([]byte(key)); raw != nil {
			var old CoverageEntry
			if err := json.Unmarshal(raw, &old); err == nil {
				old.Count++
				old.Status = c.Status
				old.Notes = c.Notes
				old.ObservedResult = c.ObservedResult
				old.Depth = c.Depth // v7.0.0 核对加固⑦：Depth 必须随更新回写——同键二次提交带 depth 会被静默丢弃（盲态门复核场景必现）
				old.Stage = c.Stage
				// v7.9.0 G1：Category/Targets 随更新回写（同键二次提交声明 targets 变化须生效）
				if c.Category != "" {
					old.Category = c.Category
				}
			if len(c.Targets) > 0 {
				old.Targets = c.Targets
			}
			// v8.5.0 G1/P0-4：Classes 随更新回写（同键二次提交声明类变化须生效）
			if len(c.Classes) > 0 {
				old.Classes = c.Classes
			}
			// v8.5.0 S4/P2-11：hypotheses 假设账随更新回写
			if c.HypothesesJSON != "" {
				old.HypothesesJSON = c.HypothesesJSON
			}
			// v8.5.0 终审 I-2：探测失败台账按日累积（合并追加不覆盖；仅真实探测失败观测入账）
			if isProbeFailObserved(c.ObservedResult) {
				old.ProbeFailDays = append(old.ProbeFailDays, NowFunc().UTC().Format("2006-01-02"))
			}
			if postClosure && !old.PostClosure {
					old.PostClosure = true
					old.PostClosureRef = c.Stage // 复核 H3
					s.notePostClosure(c.ProjectID, "覆盖单元", c.Endpoint)
				}
				old.LastSeen = time.Now()
				return b.Put([]byte(key), mustJSON(&old))
			}
		}
		c.Count = 1
		if isProbeFailObserved(c.ObservedResult) {
			c.ProbeFailDays = []string{NowFunc().UTC().Format("2006-01-02")}
		}
		c.FirstSeen = time.Now()
		c.LastSeen = time.Now()
		return b.Put([]byte(key), mustJSON(c))
	})
	if err != nil {
		return nil, err
	}
	var out CoverageEntry
	_ = s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketCoverage, key, &out) })
	return &out, nil
}

// AddCoverageKeepKey v4.6：按原始键写入（绕过归一化合并）——供历史数据迁移/导入与门禁测试使用。
func (s *Store) AddCoverageKeepKey(c *CoverageEntry) error {
	key := strings.Join([]string{c.ProjectID, c.Endpoint, c.Param, c.VulnClass}, "\x00")
	if c.Count == 0 {
		c.Count = 1
	}
	if c.FirstSeen.IsZero() {
		c.FirstSeen = time.Now()
	}
	if c.LastSeen.IsZero() {
		c.LastSeen = time.Now()
	}
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCoverage, key, c) })
}

func (s *Store) ListCoverage(projectID string) ([]*CoverageEntry, error) {
	var out []*CoverageEntry
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCoverage).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), projectID+"\x00") {
				return nil
			}
			var c CoverageEntry
			if err := json.Unmarshal(v, &c); err == nil {
				out = append(out, &c)
			}
			return nil
		})
	})
	return out, err
}

// ---------- Token/成本账本（移植自 deadend 分账 + strix 双账） ----------

// UsageRecord 项目级用量：按阶段分账，成本按配置单价估算。
type UsageRecord struct {
	ProjectID   string           `json:"project_id"`
	TotalTokens int64            `json:"total_tokens"`
	InTokens    int64            `json:"in_tokens"`
	OutTokens   int64            `json:"out_tokens"`
	ByStage     map[string]int64 `json:"by_stage"`
	Calls       int              `json:"calls"`
	// v7.5.0（A4）：前缀缓存用量分账——命中率是成本北极星指标，不落账则缓存收益不可验证；
	// 供应商未回传时为 0（结构零值安全，旧记录反序列化自动补零）。
	CacheReadTokens  int64     `json:"cache_read_tokens"`
	CacheWriteTokens int64     `json:"cache_write_tokens"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// AddUsage 累计用量（输入/输出分账，成本按当前单价在展示层计算）。
func (s *Store) AddUsage(projectID, stage string, inTokens, outTokens int64) (*UsageRecord, error) {
	return s.AddUsageExt(projectID, stage, inTokens, outTokens, 0, 0)
}

// AddUsageExt v7.5.0（A4）：带缓存用量的累计入账（cache 读/写分开分账）。
func (s *Store) AddUsageExt(projectID, stage string, inTokens, outTokens, cacheRead, cacheWrite int64) (*UsageRecord, error) {
	// v8.2.0 E1（三视角审计·工程 A1/E1）：读-改-写合并进单个 Update 事务——原 View 读 +
	// Update 写两事务并发丢更新（主线/子代理/chat 三路入账，token 少记 → 熔断线被低估
	// 推迟甚至不触发）；bbolt 写事务互斥即原子。View 失败吞错路径随之消失。
	var rec UsageRecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		rec = UsageRecord{ProjectID: projectID, ByStage: map[string]int64{}}
		if raw := tx.Bucket(bucketUsage).Get([]byte(projectID)); raw != nil {
			if jerr := json.Unmarshal(raw, &rec); jerr != nil {
				return jerr
			}
		}
		if rec.ByStage == nil {
			rec.ByStage = map[string]int64{}
		}
		total := inTokens + outTokens
		rec.TotalTokens += total
		rec.InTokens += inTokens
		rec.OutTokens += outTokens
		rec.CacheReadTokens += cacheRead
		rec.CacheWriteTokens += cacheWrite
		rec.ByStage[stage] += total
		rec.Calls++
		rec.UpdatedAt = time.Now()
		return putJSON(tx, bucketUsage, projectID, &rec)
	})
	return &rec, err
}

// ---------- v7.5.0（A4）逐调用明细账（种类维度：主线/子代理/反思/导师/参谋/对抗/摘要/chat）----------

// UsageCallRecord 单次 LLM 调用明细行（A4：此前只有项目级聚合，辅助调用与主线混账，
// 「反思门/导师各烧多少」只能靠 Calls 总数反推）。
type UsageCallRecord struct {
	ProjectID  string    `json:"project_id"`
	Kind       string    `json:"kind"` // main|subagent|reflect|mentor|brain|adversary|summary|chat
	Stage      string    `json:"stage"`
	Model      string    `json:"model,omitempty"`
	InTokens   int64     `json:"in_tokens"`
	OutTokens  int64     `json:"out_tokens"`
	CacheRead  int64     `json:"cache_read"`
	Estimate   bool      `json:"estimate"`              // A3：网关未回传 usage、按估算入账
	CacheReset bool      `json:"cache_reset,omitempty"` // v7.6.0（C1）：本调用前发生了上下文压缩——前缀缓存命中率归因（压缩就地改写历史破坏前缀稳定）
	At         time.Time `json:"at"`
}

// usageCallsCapPerProject 单项目明细行上限（环形淘汰最旧；22k 调用实测每行 ~150B，
// 5000 行封顶约 750KB，防长跑项目无界膨胀）。
const usageCallsCapPerProject = 5000

// SaveUsageCall 落一行调用明细；超上限淘汰该项目最旧行。
func (s *Store) SaveUsageCall(r *UsageCallRecord) error {
	if r == nil || r.ProjectID == "" {
		return nil
	}
	if r.At.IsZero() {
		r.At = time.Now()
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsageCalls)
		key := fmt.Sprintf("%s|%020d", r.ProjectID, r.At.UnixNano())
		if err := putJSON(tx, bucketUsageCalls, key, r); err != nil {
			return err
		}
		// 环形淘汰：前缀扫描计数，超限删最旧（bbolt 字序键，前缀即最旧在前）
		prefix := []byte(r.ProjectID + "|")
		var keys [][]byte
		c := b.Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			keys = append(keys, append([]byte{}, k...))
		}
		for i := 0; i < len(keys)-usageCallsCapPerProject; i++ {
			if err := b.Delete(keys[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListUsageCalls 最近 N 行调用明细（时间倒序；键字序=时间正序，倒序遍历即最新在前）。
func (s *Store) ListUsageCalls(projectID string, limit int) []UsageCallRecord {
	out := []UsageCallRecord{}
	if limit <= 0 {
		limit = 100
	}
	_ = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsageCalls)
		if b == nil {
			return nil
		}
		prefix := []byte(projectID + "|")
		c := b.Cursor()
		for k, v := c.Last(); k != nil && len(out) < limit; k, v = c.Prev() {
			if !bytes.HasPrefix(k, prefix) {
				continue
			}
			var r UsageCallRecord
			if json.Unmarshal(v, &r) == nil {
				out = append(out, r)
			}
		}
		return nil
	})
	return out
}

// UsageCallsStats v7.5.0（A4/A5）：按调用种类聚合（calls/in/out/cache_read）——
// 辅助调用成本占比与缓存命中率的数据源。
func (s *Store) UsageCallsStats(projectID string) map[string]map[string]int64 {
	stats := map[string]map[string]int64{}
	add := func(kind string, r *UsageCallRecord) {
		m := stats[kind]
		if m == nil {
			m = map[string]int64{}
			stats[kind] = m
		}
		m["calls"]++
		m["in"] += r.InTokens
		m["out"] += r.OutTokens
		m["cache_read"] += r.CacheRead
	}
	_ = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsageCalls)
		if b == nil {
			return nil
		}
		prefix := []byte(projectID + "|")
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var r UsageCallRecord
			if json.Unmarshal(v, &r) == nil {
				add(r.Kind, &r)
			}
		}
		return nil
	})
	return stats
}

func (s *Store) GetUsage(projectID string) (*UsageRecord, error) {
	var rec UsageRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketUsage, projectID, &rec) })
	if err != nil {
		return &UsageRecord{ProjectID: projectID, ByStage: map[string]int64{}}, nil
	}
	return &rec, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// ---------- 设置（加密后落库）与对话持久化 ----------

func (s *Store) SaveSetting(key string, val []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketSettings).Put([]byte(key), val) })
}

func (s *Store) GetSetting(key string) ([]byte, bool) {
	var out []byte
	_ = s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSettings).Get([]byte(key))
		if v != nil {
			out = append([]byte{}, v...)
		}
		return nil
	})
	return out, out != nil
}

func (s *Store) SaveChat(projectID string, msgs []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketChats).Put([]byte(projectID), msgs) })
}

func (s *Store) LoadChat(projectID string) ([]byte, bool) {
	var out []byte
	_ = s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketChats).Get([]byte(projectID))
		if v != nil {
			out = append([]byte{}, v...)
		}
		return nil
	})
	return out, out != nil
}

func (s *Store) DeleteChat(projectID string) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketChats).Delete([]byte(projectID)) })
}

// ---------- 子任务（PentAGI 双层任务模型移植） ----------

func (s *Store) AddSubtask(t *Subtask) (string, error) {
	t.ID = newID("ST")
	now := time.Now()
	t.CreatedAt, t.UpdatedAt = now, now
	if t.Status == "" {
		t.Status = "created"
	}
	return t.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketSubtasks, t.ID, t) })
}

func (s *Store) SaveSubtask(t *Subtask) error {
	t.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketSubtasks, t.ID, t) })
}

func (s *Store) GetSubtask(id string) (*Subtask, error) {
	var t Subtask
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketSubtasks, id, &t) })
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListSubtasks 返回项目子任务（创建时间升序，同阶段内按计划顺序）。
func (s *Store) ListSubtasks(projectID string) ([]*Subtask, error) {
	out, err := listBy[Subtask](s, bucketSubtasks, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// DeleteStageSubtasks 清空某阶段现有计划（plan_subtasks 全量重建时用）。
func (s *Store) DeleteStageSubtasks(projectID, stage string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketSubtasks).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var t Subtask
			if json.Unmarshal(v, &t) == nil && t.ProjectID == projectID && t.Stage == stage {
				if err := c.Delete(); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// MoveStageSubtasksToArchive v7.4.3：重建前把该阶段现有计划整体转入 subtask_archive
// （键=ST 编号，附 ArchivedAt）——历史计划只挪不删，返回归档条数。
func (s *Store) MoveStageSubtasksToArchive(projectID, stage string) (int, error) {
	moved := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		live := tx.Bucket(bucketSubtasks)
		arch := tx.Bucket(bucketSubtaskArchive)
		if live == nil || arch == nil {
			return fmt.Errorf("归档桶未初始化")
		}
		type kv struct {
			key []byte
			t   Subtask
		}
		var doomed []kv
		c := live.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var t Subtask
			if json.Unmarshal(v, &t) == nil && t.ProjectID == projectID && t.Stage == stage {
				doomed = append(doomed, kv{key: append([]byte{}, k...), t: t})
			}
		}
		for _, d := range doomed {
			d.t.ArchivedAt = time.Now()
			raw, err := json.Marshal(&d.t)
			if err != nil {
				return err
			}
			if err := arch.Put(d.key, raw); err != nil {
				return err
			}
			if err := live.Delete(d.key); err != nil {
				return err
			}
			moved++
		}
		return nil
	})
	return moved, err
}

// ListArchivedSubtasks 返回项目已归档子任务（归档时间降序——最近重建的排前）。
func (s *Store) ListArchivedSubtasks(projectID string) ([]*Subtask, error) {
	out, err := listBy[Subtask](s, bucketSubtaskArchive, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].ArchivedAt.After(out[j].ArchivedAt) })
	return out, err
}

// ---------- 向人提问（PentAGI ask_user 移植，全量留痕） ----------

func (s *Store) AddAsk(a *AskRecord) (string, error) {
	a.ID = newID("AQ")
	a.CreatedAt = time.Now()
	if a.Status == "" {
		a.Status = "pending"
	}
	return a.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAsks, a.ID, a) })
}

func (s *Store) SaveAsk(a *AskRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketAsks, a.ID, a) })
}

func (s *Store) GetAsk(id string) (*AskRecord, error) {
	var a AskRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketAsks, id, &a) })
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListAsks(projectID string) ([]*AskRecord, error) {
	out, err := listBy[AskRecord](s, bucketAsks, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

// LastEvidenceIDs 取项目（可限阶段）最近 n 条证据编号——用于发现自动关联证据。
func (s *Store) LastEvidenceIDs(projectID, stage string, n int) []string {
	all, err := s.ListEvidence(projectID)
	if err != nil {
		return nil
	}
	var ids []string
	for i := len(all) - 1; i >= 0 && len(ids) < n; i-- {
		if stage == "" || all[i].Stage == stage {
			ids = append(ids, all[i].ID)
		}
	}
	return ids
}

// LastActionEvidenceIDs v8.8.0 P0-05（方案 §5.3/§14.1）：最近 n 条真实动作证据编号——
// 供确证 Finding 的证据关联。与 LastEvidenceIDs 的差别：被治理门拦截/拒绝的动作审计记录
//（Risk=Forbidden）不计入——审计留痕是治理事实，不是漏洞证据（方案 §5.3：证据须有可信度
// 与完整性状态，拦截回执不支撑测试结论）。
func (s *Store) LastActionEvidenceIDs(projectID, stage string, n int) []string {
	all, err := s.ListEvidence(projectID)
	if err != nil {
		return nil
	}
	var ids []string
	for i := len(all) - 1; i >= 0 && len(ids) < n; i-- {
		if stage != "" && all[i].Stage != stage {
			continue
		}
		if all[i].Risk == "FORBIDDEN" {
			continue
		}
		ids = append(ids, all[i].ID)
	}
	return ids
}

// ---------- 执行消息流（PentAGI 式消息流持久化：对话消息/工具调用/引擎日志） ----------

// StreamRecord 执行流单条记录：kind ∈ msg（AI 对话消息）/tool（工具调用）/log（引擎日志）。
// 全量落库，Web 刷新后按 seq 回填，与 WebSocket 实时推送互补。
type StreamRecord struct {
	Seq    int64     `json:"seq"`
	Kind   string    `json:"kind"` // msg/tool/log
	Stage  string    `json:"stage,omitempty"`
	Role   string    `json:"role,omitempty"`   // msg 用：assistant
	Text   string    `json:"text,omitempty"`   // msg/log 用
	Tool   string    `json:"tool,omitempty"`   // tool 用
	Args   string    `json:"args,omitempty"`   // tool 用
	Result string    `json:"result,omitempty"` // tool 用
	Ts     time.Time `json:"ts"`
}

const streamKeepPerProject = 2000 // 每项目保留上限，超出滚动淘汰最旧

func streamKey(projectID string, seq int64) []byte {
	return []byte(fmt.Sprintf("%s|%016d", projectID, seq))
}

// AddStream 追加一条执行流记录（seq 全局单调递增）。落盘前去 AI 化清洗（剥离 pictograph emoji）。
func (s *Store) AddStream(projectID string, r *StreamRecord) (int64, error) {
	r.Text = events.SanitizeEmoji(r.Text)
	var seq uint64
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketStream)
		seq, _ = b.NextSequence()
		r.Seq = int64(seq)
		r.Ts = time.Now()
		if err := b.Put(streamKey(projectID, r.Seq), mustJSON(r)); err != nil {
			return err
		}
		return pruneStream(tx, b, projectID)
	})
	return r.Seq, err
}

// pruneStream 每项目 live 桶只保留最近 streamKeepPerProject 条；淘汰件转入 stream_archive
// （v7.4.3 起「只挪不删」——控制台留痕全量可回填，历史不再蒸发）。
func pruneStream(tx *bolt.Tx, b *bolt.Bucket, projectID string) error {
	ab := tx.Bucket(bucketStreamArchive)
	prefix := []byte(projectID + "|")
	c := b.Cursor()
	var n int
	var oldest []byte
	for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		n++
		if n == 1 {
			oldest = append([]byte{}, k...)
		}
	}
	for i := n; i > streamKeepPerProject && oldest != nil; i-- {
		if ab != nil {
			if v := b.Get(oldest); v != nil {
				_ = ab.Put(oldest, append([]byte{}, v...)) // 同键（ID|seq）原样转存
			}
		}
		if err := b.Delete(oldest); err != nil {
			return err
		}
		oldest = nextStreamKey(oldest, prefix)
	}
	return nil
}

func nextStreamKey(k, prefix []byte) []byte {
	if k == nil {
		return nil
	}
	n := append([]byte{}, k...)
	for i := len(n) - 1; i >= len(prefix); i-- {
		if n[i] < 0xff {
			n[i]++
			return n
		}
		n[i] = 0
	}
	return nil
}

// ListStream 返回项目执行流（seq 升序）；after>0 时只返回其后增量。
func (s *Store) ListStream(projectID string, after int64) ([]*StreamRecord, int64, error) {
	out := []*StreamRecord{}
	last := after
	prefix := []byte(projectID + "|")
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketStream).Cursor()
		start := streamKey(projectID, after+1)
		for k, v := c.Seek(start); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var r StreamRecord
			if err := json.Unmarshal(v, &r); err == nil {
				out = append(out, &r)
				if r.Seq > last {
					last = r.Seq
				}
			}
		}
		return nil
	})
	return out, last, err
}

// v7.4.3 分页读取：live 桶只保最近 streamKeepPerProject 条，更早记录在 stream_archive。
// Tail/Before 两读法联合两桶（live 优先、archive 补齐），前端「最新窗口 + 加载更早」即全量历史。

// ListStreamTail 返回最近 limit 条（升序）与全局最大 seq；exhausted=false 表示还有更早记录可分页。
// 实战性能口径：live 桶（≤2000）优先，仅不足 limit 时才从归档桶反向按需补齐——
// 重连/刷新高频路径不做归档全量扫描。
func (s *Store) ListStreamTail(projectID string, limit int) (out []*StreamRecord, last int64, exhausted bool, err error) {
	if limit <= 0 {
		limit = 2000
	}
	prefix := []byte(projectID + "|")
	err = s.db.View(func(tx *bolt.Tx) error {
		var live []*StreamRecord
		if b := tx.Bucket(bucketStream); b != nil {
			c := b.Cursor()
			for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
				var r StreamRecord
				if json.Unmarshal(v, &r) == nil {
					live = append(live, &r)
					if r.Seq > last {
						last = r.Seq
					}
				}
			}
		}
		var older []*StreamRecord // 归档尾段（降序收集后反转）
		if len(live) < limit {
			if ab := tx.Bucket(bucketStreamArchive); ab != nil {
				c := ab.Cursor()
				for k, v := c.Last(); k != nil; k, v = c.Prev() {
					if !bytes.HasPrefix(k, prefix) {
						if bytes.Compare(k, prefix) < 0 {
							break // 已低于本项目键域：整段结束
						}
						continue // 其他项目更高 ID 键：继续回走
					}
					var r StreamRecord
					if json.Unmarshal(v, &r) == nil {
						older = append(older, &r)
						if len(older) >= limit-len(live) {
							break
						}
					}
				}
			}
		}
		for i, j := 0, len(older)-1; i < j; i, j = i+1, j-1 {
			older[i], older[j] = older[j], older[i]
		}
		all := append(older, live...)
		if len(all) > limit { // 防御：live+older 本应 ≤ limit
			all = all[len(all)-limit:]
		}
		if len(all) > 0 {
			exhausted = !streamHasOlder(tx, prefix, all[0].Seq)
		} else {
			exhausted = true
		}
		out = all
		return nil
	})
	return out, last, exhausted, err
}

// ListStreamBefore 返回 seq<before 的最近 limit 条（升序）；exhausted=false 表示其后仍有更早记录。
func (s *Store) ListStreamBefore(projectID string, before, limit int64) (out []*StreamRecord, exhausted bool, err error) {
	if limit <= 0 {
		limit = 1000
	}
	lim := int(limit)
	prefix := []byte(projectID + "|")
	err = s.db.View(func(tx *bolt.Tx) error {
		// 两桶各取该界内尾段（降序走游标），合并后截尾反转。
		var desc []*StreamRecord
		for _, bkt := range []*bolt.Bucket{tx.Bucket(bucketStream), tx.Bucket(bucketStreamArchive)} { // live(新)→archive(旧)
			if bkt == nil {
				continue
			}
			c := bkt.Cursor()
			start := streamKey(projectID, before) // 排他上界
			k, v := c.Seek(start)
			if k == nil {
				k, v = c.Last() // 上界后无键（ Seek 越过桶尾）：从桶尾回走
			}
			for ; k != nil; k, v = c.Prev() {
				if bytes.HasPrefix(k, prefix) {
					var r StreamRecord
					if json.Unmarshal(v, &r) == nil && r.Seq < before {
						desc = append(desc, &r)
						if len(desc) >= lim {
							break
						}
					}
					continue // 本项目域内连续：seq>=before 的键继续回走取更早
				}
				// 非本项目键：高于本域上界（其他项目 ID 更大）继续回走；低于本域下界则整段结束
				if bytes.Compare(k, prefix) < 0 {
					break
				}
			}
		}
		sort.Slice(desc, func(i, j int) bool { return desc[i].Seq < desc[j].Seq })
		if len(desc) > lim {
			desc = desc[len(desc)-lim:]
		}
		out = desc
		// exhausted：空结果=界前已无任何记录（直接见底）；非空则看首条之前是否还有更早
		if len(out) > 0 {
			exhausted = !streamHasOlder(tx, prefix, out[0].Seq)
		} else {
			exhausted = true
		}
		return nil
	})
	return out, exhausted, err
}

// streamHasOlder 判定是否还有 seq<oldest 的记录（单步判定：归档桶首记录即该项目最旧记录——
// 淘汰件按 seq 单调转入，归档升序；live 桶任何记录都不可能早于归档首件）。
func streamHasOlder(tx *bolt.Tx, prefix []byte, oldest int64) bool {
	ab := tx.Bucket(bucketStreamArchive)
	if ab == nil {
		return false
	}
	c := ab.Cursor()
	k, v := c.Seek(prefix)
	if k == nil || !bytes.HasPrefix(k, prefix) {
		return false
	}
	var r StreamRecord
	return json.Unmarshal(v, &r) == nil && r.Seq < oldest
}

// ---------- v3.3.0 项目黑板（facts）与战利品库（loot） ----------

// UpsertFact 同 project+key 幂等写入：已存在则更新 value/confidence/links/note（保留创建时间）。
func (s *Store) UpsertFact(f *FactRecord) (string, error) {
	if f.Confidence != "confirmed" && f.Confidence != "tentative" && f.Confidence != "deprecated" {
		f.Confidence = "tentative"
	}
	now := time.Now()
	if f.ID == "" {
		f.ID = newID("FC")
	}
	f.UpdatedAt = now
	err := s.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketFacts).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var old FactRecord
			if json.Unmarshal(v, &old) == nil && old.ProjectID == f.ProjectID && old.Key == f.Key {
				f.ID = old.ID
				f.CreatedAt = old.CreatedAt
				if f.CreatedAt.IsZero() {
					f.CreatedAt = now
				}
				return putJSON(tx, bucketFacts, old.ID, f)
			}
		}
		if f.CreatedAt.IsZero() {
			f.CreatedAt = now
		}
		return putJSON(tx, bucketFacts, f.ID, f)
	})
	return f.ID, err
}

// ListFacts 返回项目事实（最近更新优先，limit<=0 全量）。
func (s *Store) ListFacts(projectID string, limit int) ([]*FactRecord, error) {
	out, err := listBy[FactRecord](s, bucketFacts, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

// AddLoot 登记战利品（掩码摘要）。
func (s *Store) AddLoot(l *LootRecord) (string, error) {
	l.ID = newID("LT")
	if l.CreatedAt.IsZero() {
		l.CreatedAt = time.Now()
	}
	return l.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketLoot, l.ID, l) })
}

// ListLoot 返回项目战利品（最新优先，limit<=0 全量）。
func (s *Store) ListLoot(projectID string, limit int) ([]*LootRecord, error) {
	out, err := listBy[LootRecord](s, bucketLoot, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

// ---------- v5.5.0 结构化凭据仓库（静态加密；明文不落库，密文按项目隔离） ----------
// 设计约定（docs/repair-plan-capability-20261118.md 方案 A）：
//   - SecretCiphertext 为 AES-256-GCM 密文（nonce||ciphertext，加密封装版本化），由 credentials 包加密后写入；
//   - 存储层不接触明文，也不做掩码——展示层（引擎工具回执/UI）只输出 CredentialMeta 派生的掩码；
//   - Loot 库继续只登记掩码摘要（纪律不变），凭据本体在 credentials 桶，两者可用 SourceLootID 关联。

type CredentialRecord struct {
	ID               string    `json:"id"` // cred- 前缀
	ProjectID        string    `json:"project_id"`
	Target           string    `json:"target"`                   // 归属目标（主机/服务/账号）
	Identity         string    `json:"identity"`                 // 身份名（如 operator / viewer；同 role 多会话用 operator/session-2）
	Role             string    `json:"role,omitempty"`           // 可选角色标注（admin/user/…）
	Kind             string    `json:"kind"`                     // bearer/basic/cookie/header/token
	Username         string    `json:"username,omitempty"`       // 可选（basic 场景）；展示时由引擎层掩码
	SecretCiphertext []byte    `json:"secret_ciphertext"`        // AES-GCM 密文（nonce||ciphertext）
	SecretVersion    int       `json:"secret_version"`           // 加密封装版本（v1）
	SourceLootID     string    `json:"source_loot_id,omitempty"` // 可选关联 Loot 记录（不回填明文）
	Status           string    `json:"status"`                   // active/revoked
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	// v5.6.0 凭据来源谱系（S2 伪造凭证轨：真实→还原→伪造→矩阵的引擎级可追溯）：
	Origin   string `json:"origin,omitempty"`    // real（客户提供）/ forged（伪造构造）/ derived（由真实凭据推导还原）
	ParentID string `json:"parent_id,omitempty"` // 伪造/派生的父凭据 cred-<id>
	Method   string `json:"method,omitempty"`    // 伪造/派生方法（如 jwt-none、alg-confusion、cookie-forge、token-relay）
}

// AddCredential 写入一条凭据（ID/时间戳为空时补齐）；密文由调用方加密。
func (s *Store) AddCredential(c *CredentialRecord) (string, error) {
	if c.ID == "" {
		c.ID = newID("cred")
	}
	if c.Status == "" {
		c.Status = "active"
	}
	c.CreatedAt = time.Now()
	c.UpdatedAt = c.CreatedAt
	return c.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCredentials, c.ID, c) })
}

// SaveCredential 覆盖写（撤销/更新用，保留原 ID）。
func (s *Store) SaveCredential(c *CredentialRecord) error {
	c.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCredentials, c.ID, c) })
}

// GetCredential 按 id 读取（含密文；解密由 credentials 服务完成）。
func (s *Store) GetCredential(projectID, id string) (*CredentialRecord, error) {
	var c CredentialRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketCredentials, id, &c) })
	if err != nil {
		return nil, err
	}
	if c.ProjectID != projectID {
		return nil, fmt.Errorf("凭据 %s 不属于项目 %s", id, projectID)
	}
	return &c, nil
}

// ListCredentials 项目全部凭据（含密文，仅服务层内部使用；展示走掩码投影）。
func (s *Store) ListCredentials(projectID string) ([]*CredentialRecord, error) {
	return listBy[CredentialRecord](s, bucketCredentials, projectID)
}

// ---------- v5.5.0 工具回执归档（压缩可恢复） ----------
// compactMsgs 存根化旧工具回执前，原文先归档本桶；search_memory 支持 receipt:<id> 取回原文。
// 键为回执 ID（追加式，不覆盖），压缩多轮不互相覆盖；项目删除时一并清理。

type ReceiptRecord struct {
	ID        string    `json:"id"` // rpt- 前缀
	ProjectID string    `json:"project_id"`
	Stage     string    `json:"stage,omitempty"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// SaveReceipt 归档一条工具回执原文，返回 receipt id。
func (s *Store) SaveReceipt(projectID, stage, content string) (string, error) {
	r := &ReceiptRecord{ID: newID("rpt"), ProjectID: projectID, Stage: stage, Content: content, CreatedAt: time.Now()}
	return r.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketReceipts, r.ID, r) })
}

// GetReceipt 按 id 取回原文（跨项目读取在服务层由调用方保证 project 归属校验）。
func (s *Store) GetReceipt(id string) (*ReceiptRecord, error) {
	var r ReceiptRecord
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketReceipts, id, &r) })
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ---------- v3.4.0 组织级教训库（lessons） ----------

// AddLesson 登记脱敏教训（合规校验由引擎层完成，存储层只落库）。
func (s *Store) AddLesson(l *LessonRecord) (string, error) {
	l.ID = newID("LS")
	if l.CreatedAt.IsZero() {
		l.CreatedAt = time.Now()
	}
	return l.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketLessons, l.ID, l) })
}

// ---------- v4.6 A2 验证队列（VerificationTask 一等对象）----------
// 立项依据（审计）：「脚本就绪未执行」线索散落在 coverage notes/交付物文字里，收口时不可调度、
// 不可统计——1AC8 七条线/14A1 五条线全部静默蒸发。VT 使待验证项可登记、可流转、可在 S7 强制清点。

type VerificationTask struct {
	ID              string    `json:"id"`
	ProjectID       string    `json:"project_id"`
	Stage           string    `json:"stage"`
	Title           string    `json:"title"`                      // 验证目标（如"wcId SQLi 布尔确认"）
	ReadyAssets     string    `json:"ready_assets,omitempty"`     // 就绪资产（脚本/PoC/参数字典路径，分号分隔）
	StartConditions string    `json:"start_conditions,omitempty"` // 启动条件（如"浏览器通道恢复"）
	CostNote        string    `json:"cost_note,omitempty"`        // 预估成本（轮次/时间）
	Priority        int       `json:"priority,omitempty"`         // 1=最高（impact-rank 对齐）
	Status          string    `json:"status"`                     // pending/ready/executed/closed-roe/deferred
	ResultRef       string    `json:"result_ref,omitempty"`       // 执行结果/证据/移交位置
	Note            string    `json:"note,omitempty"`             // 处置理由（closed-roe/deferred 必填）
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (s *Store) AddVT(t *VerificationTask) (string, error) {
	t.ID = newID("VT")
	t.CreatedAt = time.Now()
	t.UpdatedAt = t.CreatedAt
	if t.Status == "" {
		t.Status = "pending"
	}
	return t.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketVTs, t.ID, t) })
}

func (s *Store) UpdateVT(t *VerificationTask) error {
	t.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketVTs, t.ID, t) })
}

func (s *Store) ListVTs(projectID string) ([]*VerificationTask, error) {
	return listBy[VerificationTask](s, bucketVTs, projectID)
}

// ListLessons 最近教训（limit<=0 全量）。
func (s *Store) ListLessons(limit int) ([]*LessonRecord, error) {
	out := []*LessonRecord{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketLessons).ForEach(func(_, v []byte) error {
			var rec LessonRecord
			if json.Unmarshal(v, &rec) == nil {
				out = append(out, &rec)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

// ---------- v6.0.1 P5 未定性候选（三态归档：open → finding / vt / excluded） ----------

// Candidate 未定性候选账本（v6.0.1 C28 数据源）。
// 实证事故：GetCaptchaImg「匿名可批量取码」在交付物标注「待评估」后既非 finding、非 VT、
// 非显式排除——收口无人负责，成为漏报温床。规则：任何「待评估/未定性」线索必须落位本账本，
// 且阶段收口（S4/S5）时 Disposition 不得停留 open。
type Candidate struct {
	ID             string    `json:"id"`
	ProjectID      string    `json:"project_id"`
	Stage          string    `json:"stage"`
	Title          string    `json:"title"`
	Target         string    `json:"target,omitempty"`
	EvidenceRef    string    `json:"evidence_ref,omitempty"`    // evidence/… 或 EV- 编号
	Disposition    string    `json:"disposition"`               // open / finding / vt / excluded
	DispositionRef string    `json:"disposition_ref,omitempty"` // finding ID / VT ID / 排除证据文件
	Reason         string    `json:"reason,omitempty"`          // 归位理由（excluded 强制）
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AddCandidate 新增候选（初始 open）。
func (s *Store) AddCandidate(c *Candidate) (string, error) {
	c.ID = newID("CD")
	c.CreatedAt = time.Now()
	c.UpdatedAt = c.CreatedAt
	if c.Disposition == "" {
		c.Disposition = "open"
	}
	return c.ID, s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCandidates, c.ID, c) })
}

// SaveCandidate 更新候选（update_candidate 归位流转）。
func (s *Store) SaveCandidate(c *Candidate) error {
	c.UpdatedAt = time.Now()
	return s.db.Update(func(tx *bolt.Tx) error { return putJSON(tx, bucketCandidates, c.ID, c) })
}

// GetCandidate 按 id 取候选。
func (s *Store) GetCandidate(id string) (*Candidate, error) {
	var c Candidate
	err := s.db.View(func(tx *bolt.Tx) error { return getJSON(tx, bucketCandidates, id, &c) })
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListCandidates 项目全部候选（创建序）。
func (s *Store) ListCandidates(projectID string) ([]*Candidate, error) {
	out, err := listBy[Candidate](s, bucketCandidates, projectID)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// RevokeActivePermits v9.7.2：项目熔断撤销全部 active Permit（事务内先收集后回写）。
func (s *Store) RevokeActivePermits(projectID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		if bkt == nil {
			return nil
		}
		var keys [][]byte
		var vals [][]byte
		c := bkt.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var pr PermitRecord
			if json.Unmarshal(v, &pr) == nil && pr.ProjectID == projectID && pr.Status == "active" {
				pr.Status = "revoked"
				data, merr := json.Marshal(&pr)
				if merr != nil {
					continue
				}
				keys = append(keys, []byte(k))
				vals = append(vals, data)
			}
		}
		for i := range keys {
			if err := bkt.Put(keys[i], vals[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// SubmitWithPayload v9.8.0（方案 V1.1 §4.5 R02）：向项目阶段任务图提交带 Payload 的任务。
func (s *Store) SubmitWithPayload(projectID, stage, taskID string, payload map[string]string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("task_graphs"))
		if bkt == nil {
			return nil
		}
		key := projectID + "|" + stage
		var snap TaskGraphSnapshot
		if v := bkt.Get([]byte(key)); v != nil {
			if jerr := json.Unmarshal(v, &snap); jerr != nil {
				snap = TaskGraphSnapshot{ProjectID: projectID, Stage: stage}
			}
		} else {
			snap = TaskGraphSnapshot{ProjectID: projectID, Stage: stage}
		}
		snap.Nodes = append(snap.Nodes, GraphNodeSnapshot{
			ID: taskID, State: 1, // TaskReady
			Labels: payload,
		})
		snap.SavedAt = time.Now()
		data, _ := json.Marshal(&snap)
		return bkt.Put([]byte(key), data)
	})
}

// SubmitWithDeps v9.8.0：向项目阶段任务图提交带依赖的任务。
func (s *Store) SubmitWithDeps(projectID, stage, taskID string, deps []string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("task_graphs"))
		if bkt == nil {
			return nil
		}
		key := projectID + "|" + stage
		var snap TaskGraphSnapshot
		if v := bkt.Get([]byte(key)); v != nil {
			if jerr := json.Unmarshal(v, &snap); jerr != nil {
				snap = TaskGraphSnapshot{ProjectID: projectID, Stage: stage}
			}
		} else {
			snap = TaskGraphSnapshot{ProjectID: projectID, Stage: stage}
		}
		snap.Nodes = append(snap.Nodes, GraphNodeSnapshot{
			ID: taskID, State: 1, DependsOn: deps,
		})
		snap.SavedAt = time.Now()
		data, _ := json.Marshal(&snap)
		return bkt.Put([]byte(key), data)
	})
}

// TaskGraphStatus 查询任务图中节点状态（字符串形式）。
func (s *Store) TaskGraphStatus(projectID, stage, taskID string) string {
	var snap TaskGraphSnapshot
	err := s.db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("task_graphs"))
		if bkt == nil {
			return nil
		}
		key := projectID + "|" + stage
		return getJSON(tx, bucketTaskGraphs, key, &snap)
	})
	if err != nil {
		return "LOAD_ERROR"
	}
	for _, n := range snap.Nodes {
		if n.ID == taskID {
			switch n.State {
			case 0:
				return "PENDING"
			case 1:
				return "READY"
			case 2:
				return "RUNNING"
			case 3:
				return "SUCCEEDED"
			case 4:
				return "FAILED"
			case 5:
				return "BLOCKED"
			case 6:
				return "CANCELLED"
			}
			return "UNKNOWN"
		}
	}
	return "NOT_FOUND"
}

// LoadAllTaskGraphSnapshots v9.8.0：加载项目全部阶段任务图快照。
func (s *Store) LoadAllTaskGraphSnapshots(projectID string) ([]TaskGraphSnapshot, error) {
	var out []TaskGraphSnapshot
	err := s.db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("task_graphs"))
		if bkt == nil {
			return nil
		}
		prefix := []byte(projectID + "|")
		c := bkt.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if len(k) > len(prefix) && string(k[:len(prefix)]) == string(prefix) {
				var snap TaskGraphSnapshot
				if json.Unmarshal(v, &snap) == nil {
					out = append(out, snap)
				}
			}
		}
		return nil
	})
	return out, err
}

// GetApprovalByDigest v10.0.2（P0-01 测试与审计辅助）：按项目+摘要定位审批工单。
func (s *Store) GetApprovalByDigest(projectID, digest string) (*Approval, error) {
	out, err := listBy[Approval](s, bucketApprovals, projectID)
	if err != nil {
		return nil, err
	}
	for _, a := range out {
		if a.ActionDigest == digest {
			return a, nil
		}
	}
	return nil, fmt.Errorf("审批工单不存在（digest %s…）", digest[:min(12, len(digest))])
}
