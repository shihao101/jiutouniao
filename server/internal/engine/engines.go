package engine

// v9.1.0 五引擎接口契约层（方案《九头鸟智能体深度优化改造方案》§13 v9.1 行 / §10.3
// 统一引擎接口建议设计 / §2.2 E1-E5）。渐进落地口径（§10：不建议一次性重写，
// 先拆职责、再迁移调用）：引擎是路由与契约层——Plan 委托真实台账统计产出执行计划，
// Execute 强制统一网关 fail-closed（模型/引擎不掌握执行权，实际动作执行仍由
// orchestrator 统一治理管道承担）；Validate 对结果做存在性核验。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"jiutouniao/internal/store"
)

// ExecutionPlan 引擎执行计划（§10.3 建议设计）。
type ExecutionPlan struct {
	Engine     string   `json:"engine"`
	Stage      string   `json:"stage"`
	Steps      []string `json:"steps"`       // 事实源统计+推进要点（台账同源，禁手写）
	BudgetNote string   `json:"budget_note"` // 预算注记（§9.2 统一预算口径）
}

// EngineResult 引擎执行结果（§10.3）。
type EngineResult struct {
	Engine      string   `json:"engine"`
	TaskID      string   `json:"task_id"`
	Status      string   `json:"status,omitempty"`      // succeeded/denied/blocked（空=兼容旧 succeeded 口径）
	ReasonCode  string   `json:"reason_code,omitempty"` // DENY/BLOCKED 原因码（§10.2 结构化可观测）
	Summary     string   `json:"summary"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"` // 产物证据引用（Validate 存在性校验，ENG-08）
	RefNotes        []string `json:"ref_notes,omitempty"`        // 证据/台账引用（EV-/F-/VT-/CD-/idn-）
	ProducedAssets  []string `json:"produced_assets,omitempty"`  // E1 产物引用
	ChildTaskIDs    []string `json:"child_task_ids,omitempty"`   // E2 下游任务
	CoverageUpdates int      `json:"coverage_updates,omitempty"` // E2/E3 覆盖写回数
	Metrics         *EngineMetrics `json:"metrics,omitempty"`    // E5 统计快照
	Blocked         []string `json:"blocked,omitempty"`          // E4 缺失前置清单
}

// ValidationResult 结果校验（§10.3）。
type ValidationResult struct {
	OK     bool     `json:"ok"`
	Issues []string `json:"issues,omitempty"`
}

// ---------- v9.5.0 P0-01 R4：五引擎真实业务执行（方案 V1.0 §3.3） ----------

// AssetSpec E1 采集载荷：单条资产规格（引擎写回 Asset 台账）。
type AssetSpec struct {
	Value  string `json:"value"`
	Kind   string `json:"kind"`   // domain/ip/service/app
	Source string `json:"source"` // 采集来源
}

// CellSpec E2 矩阵规格：单条覆盖单元（引擎写回 CoverageCell）。
type CellSpec struct {
	Endpoint    string `json:"endpoint"`
	VulnClass   string `json:"vuln_class"`
	IdentityRef string `json:"identity_ref,omitempty"`
}

// ActionSpec E3 测试动作：经 Gateway 执行的获准动作 + 观察判定依据。
type ActionSpec struct {
	Name             string `json:"name"`
	Command          string `json:"command"`           // 经治理链执行的命令
	PositiveObs      string `json:"positive_obs"`      // 阳性观察标记（观察解析判据）
	CoverageEndpoint string `json:"coverage_endpoint"` // 观察后更新的覆盖单元
	VulnClass        string `json:"vuln_class"`
}

// EnginePayload 任务载荷（各引擎的业务输入——模型/采集器产出，引擎负责领域写回）。
type EnginePayload struct {
	Assets             []AssetSpec  `json:"assets,omitempty"`              // E1
	Cells              []CellSpec   `json:"cells,omitempty"`               // E2
	Action             *ActionSpec  `json:"action,omitempty"`              // E3
	FindingRefs        []string     `json:"finding_refs,omitempty"`        // E4（确证发现引用）
	ReportEvidenceRefs []string     `json:"report_evidence_refs,omitempty"` // E5（报告证据引用，存在性校验）
}

// EngineMetrics 结构化统计快照（E5：数字来自事实源查询，§3.3 可追溯）。
type EngineMetrics struct {
	FindingsTotal     int `json:"findings_total"`
	FindingsConfirmed int `json:"findings_confirmed"`
	FindingsSuspect   int `json:"findings_suspect"`
	CoverageUnits     int `json:"coverage_units"`
	AssetsTotal       int `json:"assets_total"`
	EvidenceTotal     int `json:"evidence_total"`
}

// EngineTask 引擎任务（§10.4 统一任务接口的最小契约子集）。
type EngineTask struct {
	ID            string
	ProjectID     string
	Stage         string
	Target        string
	Preconditions []string
	Gateway       *TaskGateway   // 统一执行入口（nil = fail-closed）
	Payload       *EnginePayload // 业务载荷（各引擎领域写回输入）
	Ctx           context.Context // v10.0.1（P0-04）：任务上下文（Kill 级联取消可达；nil=Background）
}

// taskCtx 任务上下文兜底（nil → Background；引擎执行不得脱离取消链）。
func taskCtx(task *EngineTask) context.Context {
	if task.Ctx != nil {
		return task.Ctx
	}
	return context.Background()
}

// TaskGateway 统一网关句柄（§10.3：Execute 只能通过统一 Gateway 执行动作）。
// v9.1 契约层：引擎经由 Gateway 委托 orchestrator 的治理管道（授权/范围/风险/审批/
// 预算/审计在管道内强制）；引擎自身零直接执行能力。
type TaskGateway struct {
	o         *Orchestrator
	ProjectID string
}

// Authorize v9.4.0（方案 V1.0 §3.4/§4.2）：Gateway 真实消费 PEP——动作经治理门
//（授权/ROE/范围/执行档/风险/审批/预算/审计全链）确定性裁决；ALLOW 才放行。
// 返回 (allowed, decision/reason)。这是引擎 Execute 消费治理链的真实通道（非固定摘要）。
func (g *TaskGateway) Authorize(taskRef, stage, action string) (bool, string) {
	if g == nil || g.o == nil {
		return false, "FAIL_CLOSED(网关未装配)"
	}
	p, err := g.o.store.GetProject(g.ProjectID)
	if err != nil {
		return false, "FAIL_CLOSED(项目不存在)"
	}
	if msg := g.o.governanceGates(p, stage, action, "engine-gateway", false); msg != "" {
		// v9.5.1（方案 V1.0 §8.4 B3）：治理门 DENY 同样写 AuditEvent（决策全路径贯通——
		// 修复前仅审批后路径写审计，治理门拦截面审计缺失）。
		_, _ = g.o.DomainRepo().AppendAudit(auditEventByGate(p.ID, taskRef, "engine", action,
			"DENY", "DENY_BY_GATE("+truncateText(msg, 120)+")"))
		return false, "DENY_BY_GATE(" + truncateText(msg, 160) + ")"
	}
	risk := g.o.exec.ClassifyRisk(action)
	if g.o.approver == nil {
		return false, "FAIL_CLOSED(审批矩阵未装配)"
	}
	decision, aerr := g.o.approver.Request(context.Background(), p.ID, stage,
		truncateText(action, 300), risk)
	if aerr != nil {
		// v9.5.0（方案 V1.0 §8.4）：DENY 决策写 AuditEvent（追加不可变，关联 ID 贯通）。
		_, _ = g.o.DomainRepo().AppendAudit(auditEventByGate(p.ID, taskRef, "engine", action,
			"DENY", truncateText(aerr.Error(), 120)))
		return false, "DENY_BY_APPROVAL(" + truncateText(aerr.Error(), 160) + ")"
	}
	switch decision {
	case "approved", "auto-approved":
		_, _ = g.o.DomainRepo().AppendAudit(auditEventByGate(p.ID, taskRef, "engine", action,
			"ALLOW", decision))
		return true, "ALLOW(" + decision + ")"
	case "timeout":
		_, _ = g.o.DomainRepo().AppendAudit(auditEventByGate(p.ID, taskRef, "engine", action,
			"WAIT_APPROVAL", "timeout"))
		return false, "WAIT_APPROVAL_TIMEOUT(审批超时)"
	default:
		_, _ = g.o.DomainRepo().AppendAudit(auditEventByGate(p.ID, taskRef, "engine", action,
			"DENY", decision))
		return false, "DENY_BY_APPROVAL(" + decision + ")"
	}
}

// Engine 五引擎统一接口（§10.3）。
type Engine interface {
	Name() string
	CanHandle(task *EngineTask) bool
	Plan(task *EngineTask) (*ExecutionPlan, error)
	Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error)
	Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error)
}

// EngineRegistry 引擎注册表（阶段路由单一事实源）。
type EngineRegistry struct {
	engines    []Engine
	byName     map[string]Engine
	stageOwner map[string]string // 阶段→引擎 Name（§三 归并表）
}

// errNoGateway Execute 网关缺失的统一错误（fail-closed）。
var errNoGateway = errors.New("引擎 Execute 被拒绝：统一网关缺失——引擎不掌握执行权（方案 §10.3）；动作执行必须经 orchestrator 统一治理管道（授权/范围/风险/审批/预算/审计）")

// stageEngineOwner §三 归并表：八阶段+复测的主责引擎（单一事实源）。
var stageEngineOwner = map[string]string{
	"s1": "asset", "s2": "asset",
	"s3": "strategy",
	"s4": "verification", "s5": "verification",
	"s6": "attackpath", "s7": "attackpath",
	"s8": "reporting", "s9": "reporting",
	// specA/specB1/specB2/specW：§十一 专项按目标类型路由到 E1/E2/E3 组合，不设独立引擎
	//（路由表无条目 → ForStage 返回 nil，专项任务仍走既有 spec 头与治理管道）。
}

func newEngineRegistry() *EngineRegistry {
	reg := &EngineRegistry{byName: map[string]Engine{}}
	for _, e := range []Engine{
		&assetEngine{}, &strategyEngine{}, &verificationEngine{},
		&attackPathEngine{}, &reportingEngine{},
	} {
		reg.Register(e)
	}
	return reg
}

// Register 注册引擎（Name 重复 panic——装配期错误 fail-fast）。
func (r *EngineRegistry) Register(e Engine) {
	if r.byName == nil {
		r.byName = map[string]Engine{}
	}
	if _, dup := r.byName[e.Name()]; dup {
		panic(fmt.Sprintf("引擎 Name 重复: %s", e.Name()))
	}
	r.byName[e.Name()] = e
	r.engines = append(r.engines, e)
}

// All 全部引擎（注册序稳定输出）。
func (r *EngineRegistry) All() []Engine {
	out := make([]Engine, len(r.engines))
	copy(out, r.engines)
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// ForStage 阶段→主责引擎（§三 归并表）；未登记阶段返回 nil。
func (r *EngineRegistry) ForStage(stageID string) Engine {
	name, ok := stageEngineOwner[stageID]
	if !ok {
		return nil
	}
	return r.byName[name]
}

// engineRegistry orchestrator 侧注册表句柄（惰性构建）。
// BUG-V101-005 修复（v10.1.0 全流程验证，历史 BUG-CAND-05）：sync.Once 保护惰性构建——
// 多项目 Worker 并发 RunSchedulerOnce 时原 check-then-build 存在数据竞争（go race 实报形态）。
func (o *Orchestrator) engineRegistry() *EngineRegistry {
	o.engRegOnce.Do(func() {
		o.engRegistry = newEngineRegistry()
	})
	return o.engRegistry
}


// gatewayExecuteSteps 已于 v10.0.2（P0-05）删除——"计划步骤全部 ALLOW 即 succeeded"
// 的空载假成功陷阱根除；E3 动作统一走 RequestAction+Permit+消费（P0-02），E5 为账本操作。

// ---------- E1 资产与情报引擎（s1+s2：资产登记/关联/技术栈/被动情报/身份入口） ----------

type assetEngine struct{}

func (e *assetEngine) Name() string { return "asset" }
func (e *assetEngine) CanHandle(task *EngineTask) bool {
	return stageEngineOwner[task.Stage] == e.Name()
}
func (e *assetEngine) Plan(task *EngineTask) (*ExecutionPlan, error) {
	return &ExecutionPlan{Engine: e.Name(), Stage: task.Stage,
		Steps: []string{"资产台账与范围边界盘点（Asset/ScopeStatus 单一事实源）",
			"被动情报增量核查（CT/DNS/WHOIS/测绘，S1 被动口径）",
			"身份入口识别与台账登记（record_identity §5.1）"},
		BudgetNote: "被动侦察优先，主动探测按执行档与授权"}, nil
}
func (e *assetEngine) Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	// v9.5.0：Payload 写回是台账操作（不触网）——不经动作 PEP；采集动作自身的治理
	// 由采集器（模型/工具）在 dispatch 治理链承担。ENG-01 断言的是领域写回真实发生。
	// v10.0.1（P0-04）：缺少必要 Payload 必须 BLOCKED——治理门全 ALLOW 不等于业务执行
	//（原 gatewayExecuteSteps 空载假成功，方案 §2.4 禁止）。
	if task.Payload == nil || len(task.Payload.Assets) == 0 {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "EMPTY_PAYLOAD(缺少资产载荷——台账操作无从发生)", Summary: "任务被阻断"}, nil
	}
	res := &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "succeeded"}
	// v9.5.0（方案 V1.0 §3.3 E1）：领域写回——采集资产登记入台账（去重；task_id 关联）。
	// v9.9.1（方案 V1.1 §7.4 R06）：领域写回通过 DomainRepository（统一事实源生产接管）。
	o := task.Gateway.o
	repo := o.DomainRepo()
	existing, _ := repo.ListAssets(task.ProjectID)
	seen := map[string]bool{}
	for _, a := range existing {
		seen[a.Value] = true
	}
	for _, spec := range task.Payload.Assets {
		// v10.0.2（P0-06）：资产结构化校验——非法值（超长/控制字符）拒绝登记并留痕。
		if spec.Value == "" || seen[spec.Value] {
			continue
		}
		if len(spec.Value) > 253 || strings.ContainsAny(spec.Value, "\x00\n\r") {
			res.RefNotes = append(res.RefNotes, "非法资产值拒绝登记: "+truncateText(spec.Value, 40))
			continue
		}
		_, err := repo.AppendAudit(&store.AuditEventRecord{ProjectID: task.ProjectID,
			TaskID: task.ID, EngineID: e.Name(), Action: "asset-writeback:" + spec.Value,
			Decision: "ALLOW", ReasonCode: "E1_ENGINE_WRITEBACK", PolicyVersion: "v9.9.0",
			CorrelationID: task.ID, Actor: "engine"})
		_ = err
		if _, err := repo.UpsertAsset(&store.Asset{ProjectID: task.ProjectID, Stage: task.Stage,
			Type: spec.Kind, Value: spec.Value,
			Detail: "v9.5.0 E1 引擎写回（task=" + task.ID + "，来源=" + spec.Source + "）",
			ScopeStatus: "shadow_pending", ScopeEvidence: "引擎采集登记——范围判定待人工/授权流程确认",
			Source: "engine:" + spec.Source}); err != nil {
			res.Status = "blocked"
			res.ReasonCode = "ASSET_WRITEBACK_FAILED(" + truncateText(err.Error(), 100) + ")"
			return res, nil
		}
		res.ProducedAssets = append(res.ProducedAssets, spec.Value)
		seen[spec.Value] = true
	}
	res.Summary = fmt.Sprintf("E1 资产写回完成：新增 %d 条（shadow_pending 待范围判定）", len(res.ProducedAssets))
	return res, nil
}
func (e *assetEngine) Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return e.validateWithRefs(task, result)
}

// ---------- E2 攻击面分析与策略引擎（s3：威胁建模/攻击树/测试矩阵） ----------

type strategyEngine struct{}

func (e *strategyEngine) Name() string { return "strategy" }
func (e *strategyEngine) CanHandle(task *EngineTask) bool {
	return stageEngineOwner[task.Stage] == e.Name()
}
func (e *strategyEngine) Plan(task *EngineTask) (*ExecutionPlan, error) {
	return &ExecutionPlan{Engine: e.Name(), Stage: task.Stage,
		Steps: []string{"威胁建模与数据流/信任边界分析",
			"测试矩阵生成（目标×端点×参数×身份×漏洞类别 §3.2）",
			"前置条件缺口表与 E3 任务队列（preconditions §5.1）"},
		BudgetNote: "矩阵单元按 TDI 与价值排序，预算向高价值单元倾斜"}, nil
}
func (e *strategyEngine) Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	// v10.0.1（P0-04）：缺少矩阵单元载荷必须 BLOCKED（空载假成功修复）。
	if task.Payload == nil || len(task.Payload.Cells) == 0 {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "EMPTY_PAYLOAD(缺少覆盖矩阵载荷——测试矩阵无从生成)", Summary: "任务被阻断"}, nil
	}
	res := &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "succeeded"}
	// v9.5.0（方案 V1.0 §3.3 E2）：CoverageCell 写回 + 下游 E3 任务生成（依赖契约）。
	// v9.5.2（方案 V1.0 §7.4 C2）：下游任务指纹纯语义（不含 task.ID——回环重生成不重复）；
	// 生成前与活跃子任务判重（DAG-03 在引擎写回路径的承载）。
	o := task.Gateway.o
	// v10.0.1（P1-03）：领域读写统一经 DomainRepository。
	repo2 := o.DomainRepo()
	existingSubs, _ := repo2.ListSubtasks(task.ProjectID)
	fpIdx := subtaskFingerprintIndex(existingSubs)
	for _, spec := range task.Payload.Cells {
		if _, err := repo2.UpsertCoverage(&store.CoverageEntry{ProjectID: task.ProjectID,
			Stage: task.Stage, Endpoint: spec.Endpoint, VulnClass: spec.VulnClass,
			Status: "needs_follow_up", Notes: "v9.5.0 E2 矩阵生成（task=" + task.ID + "，待测）",
			IdentityRef: spec.IdentityRef}); err != nil {
			res.Status = "blocked"
			res.ReasonCode = "COVERAGE_WRITEBACK_FAILED(" + truncateText(err.Error(), 100) + ")"
			return res, nil
		}
		res.CoverageUpdates++
		title := "测试 " + spec.VulnClass + " " + spec.Endpoint
		detail := "E2 下游任务（目标=" + spec.Endpoint + "；身份=" + orDash(spec.IdentityRef) + "）"
		fp := taskFingerprintV2(task.ProjectID, title, detail)
		if _, dup := fpIdx[fp]; dup {
			continue // C2：重复矩阵提交不生成重复下游任务
		}
		sid, serr := repo2.AddSubtask(&store.Subtask{ProjectID: task.ProjectID, Stage: "s4",
			Title: title, Detail: detail, Status: "created", Fingerprint: fp})
		if serr == nil {
			res.ChildTaskIDs = append(res.ChildTaskIDs, sid)
			fpIdx[fp] = sid + "|created"
			// v9.6.1（方案 V1.0 §7.4 W1）：下游任务灌入目标阶段任务图 + 跨阶段依赖边
			//（E2 s3 → E3 s4；停止传播/恢复覆盖引擎生成任务——修复前直插台账绕过任务图）。
			g4 := o.taskGraphFor(task.ProjectID, "s4")
			if errTxt := g4.Submit(sid, nil); errTxt == "" {
				_ = g4.AddEdge(task.ID, sid)
				// E2 任务节点同步到 s4 图（跨阶段边的 from 端持久化）
				_ = o.taskGraphFor(task.ProjectID, "s4").Submit(task.ID, nil)
				_ = o.persistTaskGraph(o.store, task.ProjectID, "s4", g4)
			}
		}
	}
	res.Summary = fmt.Sprintf("E2 矩阵写回完成：%d 单元，%d 下游任务", res.CoverageUpdates, len(res.ChildTaskIDs))
	return res, nil
}
func (e *strategyEngine) Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return validateWithRefs(e.Name(), task, result)
}

// ---------- E3 漏洞发现与验证引擎（s4+s5：候选/确证/反证，§3.3） ----------

type verificationEngine struct{}

func (e *verificationEngine) Name() string { return "verification" }
func (e *verificationEngine) CanHandle(task *EngineTask) bool {
	return stageEngineOwner[task.Stage] == e.Name()
}

// Plan 委托真实台账统计（非空壳）：覆盖缺口（needs_follow_up/waf_blocked）与疑似发现
// 数量是 E3 内部 Test Planner 的事实源（§3.3 Test Planner/Skill Resolver/Verifier）。
func (e *verificationEngine) Plan(task *EngineTask) (*ExecutionPlan, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	o := task.Gateway.o
	cov, _ := o.store.ListCoverage(o.liveProjectID(task))
	nf, waf := 0, 0
	for _, c := range cov {
		switch c.Status {
		case "needs_follow_up":
			nf++
		case "waf_blocked":
			waf++
		}
	}
	suspect := 0
	if fs, err := o.store.ListFindings(o.liveProjectID(task)); err == nil {
		for _, f := range fs {
			if strings.EqualFold(f.Confidence, "疑似") {
				suspect++
			}
		}
	}
	return &ExecutionPlan{Engine: e.Name(), Stage: task.Stage,
		Steps: []string{
			fmt.Sprintf("覆盖缺口清单：needs_follow_up=%d waf_blocked=%d（按缺口优先推进）", nf, waf),
			fmt.Sprintf("疑似发现验证队列：%d 条（确证四件套：前置/POC/影响/反证，v9.0）", suspect),
			"候选账本 open 项处置（record_candidate/update_candidate C28）",
		},
		BudgetNote: "验证优先于新发现；确证四件套成本计入平均确证成本（§12.2）"}, nil
}
func (e *verificationEngine) Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	// v10.0.2（P0-05）：缺少 Action Payload 必须 BLOCKED——授权判断不等于真实执行，
	// 禁止通过 gatewayExecuteSteps 返回 succeeded（空载假成功根除）。
	if task.Payload == nil || task.Payload.Action == nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "EMPTY_PAYLOAD(缺少动作载荷——E3 无真实执行对象)", Summary: "任务被阻断"}, nil
	}
	o := task.Gateway.o
	act := task.Payload.Action
	// v10.0.2（P0-02/P0-05）：统一 ActionRequest——PEP 审批 + Permit 签发 + 执行前原子消费
	//（引擎动作与命令通道同一治理链；摘要服务端权威绑定）。
	p, gerr := o.store.GetProject(task.ProjectID)
	if gerr != nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "PROJECT_MISSING(" + truncateText(gerr.Error(), 80) + ")"}, nil
	}
	// v10.0.2（P0-02）：治理门（范围/执行档/ROE）先于 PEP——原 gateway.Authorize 内联门
	// 在重构后必须保留（修复指令：不允许绕过 Scope/ROE 校验的引擎动作）。
	if msg := o.governanceGates(p, task.Stage, act.Command, "engine-gateway", false); msg != "" {
		_, _ = o.DomainRepo().AppendAudit(auditEventByGate(task.ProjectID, task.ID, "engine", act.Command,
			"DENY", "DENY_BY_GATE("+truncateText(msg, 120)+")"))
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "denied",
			ReasonCode: "DENY_BY_GATE(" + truncateText(msg, 160) + ")",
			Summary:    "引擎动作被治理门拒绝（ENG-06：DENY 不得报告成功）"}, nil
	}
	actReq := o.buildActionRequest(p, task.Stage, "engine_verification", act.Command, o.exec.ClassifyRisk(act.Command))
	actReq.TaskID = task.ID
	actReq.ActionID = task.ID
	// v10.0.2（P0-02 #12/P1-03）：结局审计——全结局带同一 CorrelationID（失败/拒绝/取消可追踪）。
	auditOutcome := func(decision, reason string) {
		_, _ = o.DomainRepo().AppendAudit(&store.AuditEventRecord{ProjectID: task.ProjectID,
			TaskID: task.ID, EngineID: e.Name(), Action: act.Command, Decision: decision,
			ReasonCode: reason, PolicyVersion: "v10.0.2", CorrelationID: actReq.CorrelationID,
			Actor: "engine-verification"})
	}
	decision, permitID, perr := o.approver.RequestAction(taskCtx(task), &actReq)
	if perr != nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "PEP_FAILED(" + truncateText(perr.Error(), 120) + ")"}, nil
	}
	if decision != "approved" && decision != "auto-approved" {
		auditOutcome("DENY", "DENY_BY_PEP(" + decision + ")")
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "denied",
			ReasonCode: "DENY_BY_PEP(" + decision + ")", Summary: "引擎动作被治理链拒绝（ENG-06：DENY 不得报告成功）"}, nil
	}
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, actReq.Digest()); errTxt != "" {
		auditOutcome("DENY", "PERMIT_GATE")
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "PERMIT_GATE(" + truncateText(errTxt, 120) + ")"}, nil
	}
	// v10.0.2（P1-01）：红队卡配额执行时消费——失败即阻断（redteam 档高影响动作）。
	if cerr := o.approver.ConsumeRTCardForExecution(task.ProjectID, act.Command, task.Stage, "engine_verification"); cerr != nil {
		auditOutcome("DENY", "RT_QUOTA")
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "RT_QUOTA(" + truncateText(cerr.Error(), 120) + ")"}, nil
	}
	// 观察解析：真实执行获准命令（Permit 消费后）→ stdout 含阳性标记 → 疑似候选。
	// 执行统一经 SandboxManager（生命周期/清理留痕/fail-closed）；上下文 taskCtx（Kill 级联可达）。
	sbx := o.sandboxedExec(taskCtx(task), task.ProjectID, task.ID, act.Command, 30)
	if sbx.err != nil && sbx.stdout == "" && ctxCancelled(taskCtx(task)) {
		auditOutcome("STATE_CHANGE", "TASK_CANCELLED")
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "TASK_CANCELLED(任务上下文已取消——Kill 级联)"}, nil
	}
	obsOut := sbx.stdout
	res := &EngineResult{Engine: e.Name(), TaskID: task.ID}
	// v10.0.2（P0-05 #8）：结局区分——执行失败/退出非零/无输出/观察未命中不得一律 succeeded。
	if sbx.err != nil {
		auditOutcome("STATE_CHANGE", "EXEC_FAILED")
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "failed",
			ReasonCode: "EXEC_FAILED(" + truncateText(sbx.err.Error(), 120) + ")",
			Summary:    "执行基础设施失败——验证未完成，不得视为观察未命中"}, nil
	}
	if sbx.exit != 0 {
		res.RefNotes = append(res.RefNotes, fmt.Sprintf("EXIT_NONZERO(%d)——命令运行但非零退出", sbx.exit))
	}
	if strings.TrimSpace(obsOut) == "" {
		res.RefNotes = append(res.RefNotes, "NO_OUTPUT(命令无输出——观察不可判定)")
	}
	observedPositive := act.PositiveObs != "" && strings.Contains(obsOut, act.PositiveObs)
	if act.PositiveObs != "" && !observedPositive {
		res.RefNotes = append(res.RefNotes, "OBS_MISSED(观察未命中——不产生发现)")
	}
	// 证据/发现/覆盖写回统一经 DomainRepository；证据记录真实 stdout/stderr/exit。
	repo3 := o.DomainRepo()
	evID, evErr := repo3.AddEvidence(&store.EvidenceRecord{ProjectID: task.ProjectID, Stage: task.Stage,
		Type: "command", Input: truncateText(act.Command, 200),
		Output: truncateText(fmt.Sprintf("E3 执行观察：positive=%v exit=%d stdout=%s stderr=%s",
			boolStr(observedPositive), sbx.exit, obsOut, sbx.stderr), 800),
		Risk: o.exec.ClassifyRisk(act.Command), ApprovedBy: "engine-gateway", CorrelationID: actReq.CorrelationID})
	if evErr != nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "EVIDENCE_WRITE_FAILED(" + truncateText(evErr.Error(), 100) + ")"}, nil
	}
	res.EvidenceRefs = append(res.EvidenceRefs, evID)
	if observedPositive {
		fid, ferr := repo3.AddFinding(&store.Finding{ProjectID: task.ProjectID, Stage: task.Stage,
			Title: act.Name, Severity: "中", Detail: "E3 观察命中阳性标记 " + act.PositiveObs + "（候选待确证四件套）",
			Confidence: "疑似", EvidenceIDs: []string{evID}})
		if ferr == nil {
			res.RefNotes = append(res.RefNotes, "Finding: "+fid)
		}
	}
	if act.CoverageEndpoint != "" {
		if _, uerr := repo3.UpsertCoverage(&store.CoverageEntry{ProjectID: task.ProjectID,
			Stage: task.Stage, Endpoint: act.CoverageEndpoint, VulnClass: act.VulnClass,
			Status: "needs_follow_up",
			Notes: "ENG-03 观察留痕：positive=" + boolStr(observedPositive) + "（evidence=" + evID + "）"}); uerr == nil {
			res.CoverageUpdates++
		}
	}
	res.Status = "succeeded"
	res.Summary = fmt.Sprintf("E3 动作执行完成：观察 positive=%v，证据=%s，覆盖更新=%d", observedPositive, evID, res.CoverageUpdates)
	// v9.6.2（方案 V1.0 §3.5 V1）：Execute 尾部内容级自校验——EvidenceRefs 存在性。
	if issues := o.validateEvidenceRefs(task.ProjectID, res.EvidenceRefs); len(issues) > 0 {
		res.Status = "blocked"
		res.ReasonCode = "SELF_VALIDATE_FAILED(" + truncateText(strings.Join(issues, "；"), 140) + ")"
	}
	return res, nil
}

// boolStr 布尔渲染（观察留痕用）。
func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
func (e *verificationEngine) Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return validateWithRefs(e.Name(), task, result)
}

// ---------- E4 攻击路径与影响验证引擎（s6+s7：权限边界/攻击路径/影响量化） ----------

type attackPathEngine struct{}

func (e *attackPathEngine) Name() string { return "attackpath" }
func (e *attackPathEngine) CanHandle(task *EngineTask) bool {
	return stageEngineOwner[task.Stage] == e.Name()
}
func (e *attackPathEngine) Plan(task *EngineTask) (*ExecutionPlan, error) {
	return &ExecutionPlan{Engine: e.Name(), Stage: task.Stage,
		Steps: []string{"身份权限边界分析（Identity 台账 §5.1 灰盒差分）",
			"已验证发现关系分析与攻击路径图（Primitives §六原语）",
			"业务影响量化与最小化影响证明（ImpactRank 分梯级 §v8.6）",
			"收尾台账与清理移交（四元组 §S6）"},
		BudgetNote: "高影响动作须显式动作级授权（post_exploit/审批），最小化影响优先"}, nil
}
func (e *attackPathEngine) Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	// v10.0.1（P0-04）：缺少确证发现引用必须 BLOCKED（攻击图无从构建）。
	if task.Payload == nil || len(task.Payload.FindingRefs) == 0 {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "EMPTY_PAYLOAD(缺少确证发现引用——攻击路径无从分析)", Summary: "任务被阻断"}, nil
	}
	// v9.5.0（方案 V1.0 §3.3 E4）：只消费已确证 Finding——引用不存在或非确证 → BLOCKED
	// + 缺失前置清单（ENG-04：不得执行影响动作）。
	o := task.Gateway.o
	// v10.0.2（P1-02）：领域读经 DomainRepository。
	fs, _ := o.DomainRepo().ListFindings(task.ProjectID)
	byID := map[string]*store.Finding{}
	for _, f := range fs {
		byID[f.ID] = f
	}
	var blocked []string
	var confirmed []*store.Finding
	for _, ref := range task.Payload.FindingRefs {
		f, ok := byID[ref]
		if !ok {
			blocked = append(blocked, "发现引用不存在: "+ref)
			continue
		}
		if !strings.EqualFold(f.Confidence, "确证") {
			blocked = append(blocked, "发现非确证（"+f.Confidence+"）: "+ref)
			continue
		}
		confirmed = append(confirmed, f)
	}
	if len(blocked) > 0 {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "PRECONDITION_MISSING(缺失前置：" + truncateText(strings.Join(blocked, "；"), 160) + ")",
			Blocked:    blocked, Summary: "E4 前置校验未通过——影响动作未执行（ENG-04）"}, nil
	}
	// 攻击路径图构建：发现→影响节点，原语解锁边（§3.3 AttackGraph 产物）。
	var nodes []store.AttackNode
	var edges []store.AttackEdge
	var srcRefs []string
	for _, f := range confirmed {
		fn := store.AttackNode{ID: "n-f-" + strings.TrimPrefix(f.ID, "F-"), Kind: "finding", Label: truncateText(f.Title, 60)}
		im := store.AttackNode{ID: "n-imp-" + strings.TrimPrefix(f.ID, "F-"), Kind: "impact",
			Label: "影响面（rank=" + fmt.Sprint(f.ImpactRank) + "）"}
		nodes = append(nodes, fn, im)
		// v10.0.2（P0-06）：每条边带来源依据（发现→其证据引用，可追溯）。
		evSrc := "finding:" + f.ID
		if len(f.EvidenceIDs) > 0 {
			evSrc = "finding:" + f.ID + ";evidence:" + strings.Join(f.EvidenceIDs, ",")
		}
		for _, p := range f.Primitives {
			edge := store.AttackEdge{From: fn.ID, To: im.ID, Kind: "primitive-grant:" + p, Source: evSrc}
			if len(f.EvidenceIDs) > 0 {
				edge.EvidenceRef = f.EvidenceIDs[0]
			}
			edges = append(edges, edge)
		}
		if len(f.Primitives) == 0 {
			edges = append(edges, store.AttackEdge{From: fn.ID, To: im.ID, Kind: "auth-boundary",
				Source: evSrc})
		}
		srcRefs = append(srcRefs, f.ID)
	}
	// v10.0.1（P1-03）：攻击图/证据写回统一经 DomainRepository。
	repo4 := o.DomainRepo()
	agID, aerr := repo4.SaveAttackGraph(&store.AttackGraphRecord{ProjectID: task.ProjectID,
		Nodes: nodes, Edges: edges, SourceFindings: srcRefs, CreatedByTask: task.ID})
	if aerr != nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "ATTACK_GRAPH_WRITEBACK_FAILED(" + truncateText(aerr.Error(), 100) + ")"}, nil
	}
	evID, _ := repo4.AddEvidence(&store.EvidenceRecord{ProjectID: task.ProjectID, Stage: task.Stage,
		Type: "finding", Input: "attack-graph " + agID,
		Output: "E4 攻击路径构建（节点=" + fmt.Sprint(len(nodes)) + " 边=" + fmt.Sprint(len(edges)) + "）",
		Risk:   "L0", ApprovedBy: "engine-gateway"}) // E4 攻击图构建本身 L0（台账操作非外部动作）
	resE4 := &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "succeeded",
		Summary: fmt.Sprintf("E4 攻击路径构建完成：图=%s 节点=%d 边=%d（消费确证发现 %d 条）", agID, len(nodes), len(edges), len(confirmed)),
		EvidenceRefs: []string{evID},
		RefNotes:     []string{"AttackGraph: " + agID}}
	// v9.6.2 V1：E4 同款自校验挂接。
	if issues := o.validateEvidenceRefs(task.ProjectID, resE4.EvidenceRefs); len(issues) > 0 {
		resE4.Status = "blocked"
		resE4.ReasonCode = "SELF_VALIDATE_FAILED(" + truncateText(strings.Join(issues, "；"), 140) + ")"
	}
	return resE4, nil
}
func (e *attackPathEngine) Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return validateWithRefs(e.Name(), task, result)
}

// ---------- E5 报告与复测引擎（s8+s9：去重/定级/对账/复测闭环） ----------

type reportingEngine struct{}

func (e *reportingEngine) Name() string { return "reporting" }
func (e *reportingEngine) CanHandle(task *EngineTask) bool {
	return stageEngineOwner[task.Stage] == e.Name()
}
func (e *reportingEngine) Plan(task *EngineTask) (*ExecutionPlan, error) {
	return &ExecutionPlan{Engine: e.Name(), Stage: task.Stage,
		Steps: []string{"Finding 去重与风险定级（根因合并映射 §S8-1）",
			"证据引用校验与关键数字对账（P0-05/P0-06）",
			"报告生成与修复建议（报告-账本回写 §2.1）",
			"复测建议与待续清单处置承接（S7-4 复测三要素，复测由人工验收流程承接）"},
		BudgetNote: "报告数字由引擎统计生成，禁手写"}, nil
}
func (e *reportingEngine) Execute(task *EngineTask, plan *ExecutionPlan) (*EngineResult, error) {
	if task.Gateway == nil {
		return nil, errNoGateway
	}
	// v10.0.2（P0-02）：E5 报告生成为账本聚合操作（读领域对象+写交付物，非外部动作），
	// 不经动作 PEP；governanceGates 在阶段入口已强制。gatewayExecuteSteps 已删除。
	_ = plan
	// v9.5.0（方案 V1.0 §3.3 E5）：报告统计快照——数字全部来自事实源结构化查询（可追溯）；
	// 报告证据引用存在性校验（伪造引用 → 失败，ENG-05）。
	o := task.Gateway.o
	metrics := o.engineMetrics(task.ProjectID)
	res := &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "succeeded"}
	res.Metrics = &metrics
	// BUG-V101-015 修复（v10.1.0 全流程验证，P0——baseline-1 首个抵达 S8 任务图消费
	// 即整进程崩溃 crash loop）：payloadFromLabels 无 s8 分支 → s8 节点 Payload 恒为
	// nil → 此处直接解引用 task.Payload → SIGSEGV。补齐与其余四引擎一致的 nil 守卫
	// （engines.go:276/343/443/593 同模式）：无 Payload 即无证据引用要求，账本聚合照常。
	if task.Payload != nil {
		if refs := task.Payload.ReportEvidenceRefs; len(refs) > 0 {
			if issues := o.validateEvidenceRefs(task.ProjectID, refs); len(issues) > 0 {
				return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
					ReasonCode: "EVIDENCE_REFS_INVALID(" + truncateText(strings.Join(issues, "；"), 160) + ")",
					Metrics:    &metrics, Summary: "报告证据引用校验失败——数字与引用不可追溯即不得交付"}, nil
			}
			res.EvidenceRefs = append(res.EvidenceRefs, refs...)
		}
	}
	res.Summary = fmt.Sprintf("E5 报告统计快照：发现 %d（确证 %d/疑似 %d）覆盖 %d 资产 %d 证据 %d——数字来自结构化查询",
		metrics.FindingsTotal, metrics.FindingsConfirmed, metrics.FindingsSuspect,
		metrics.CoverageUnits, metrics.AssetsTotal, metrics.EvidenceTotal)
	// v9.7.0（方案 V1.1 §2.3 E5 D2）：真实报告产物——结构化对象落盘 deliverables/
	// report-engine.json（项目信息/范围/资产/端点/覆盖/发现/证据引用/攻击图/审计追踪/
	// 唯一版本号；每条漏洞关联 Finding、每条确证可追溯 Evidence；伪造引用不落盘）。
	report := map[string]any{
		"report_version":  "1.0",
		"project_id":      task.ProjectID,
		"generated_by":    "reporting-engine",
		"generated_at":    time.Now().Format(time.RFC3339),
		"metrics":         metrics,
		"evidence_refs":   res.EvidenceRefs,
	}
	if p, perr := o.store.GetProject(task.ProjectID); perr == nil {
		report["target"] = p.Target
		report["scope"] = p.Scope
		report["execution_profile"] = p.ExecutionProfile
	}
	if fs, ferr := o.store.ListFindings(task.ProjectID); ferr == nil {
		flist := make([]map[string]any, 0, len(fs))
		for _, f := range fs {
			flist = append(flist, map[string]any{
				"id": f.ID, "title": f.Title, "severity": f.Severity,
				"confidence": f.Confidence, "evidence_ids": f.EvidenceIDs,
				"poc_count": len(f.POC),
			})
		}
		report["findings"] = flist
	}
	if eps, eerr := o.store.ListEndpointRecords(task.ProjectID); eerr == nil {
		report["endpoints"] = len(eps)
	}
	if ags, aerr := o.DomainRepo().ListAttackGraphs(task.ProjectID); aerr == nil {
		report["attack_graphs"] = len(ags)
	}
	if jb, merr := json.MarshalIndent(report, "", "  "); merr == nil {
		if _, werr := o.exec.WriteFile(task.ProjectID, "deliverables/report-engine.json", string(jb)); werr != nil {
			return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
				ReasonCode: "REPORT_WRITEBACK_FAILED(" + truncateText(werr.Error(), 100) + ")",
				Metrics:    &metrics, Summary: "报告产物落盘失败——不得标记成功"}, nil
		}
		res.RefNotes = append(res.RefNotes, "Report: deliverables/report-engine.json")
	}
	// v10.0.2（P0-06）：正式 S8 Markdown 报告——由真实领域对象数据驱动生成
	//（漏洞明细/证据引用/风险分布/资产统计/修复建议），失败返回失败状态；
	// 不得只生成 report-engine.json 就宣称 S8 正式报告完成。
	md := o.buildS8ReportMarkdown(task, &metrics)
	if _, werr := o.exec.WriteFile(task.ProjectID, "deliverables/report-engine.md", md); werr != nil {
		return &EngineResult{Engine: e.Name(), TaskID: task.ID, Status: "blocked",
			ReasonCode: "S8_REPORT_WRITEBACK_FAILED(" + truncateText(werr.Error(), 100) + ")",
			Metrics:    &metrics, Summary: "S8 正式报告落盘失败——不得标记成功"}, nil
	}
	res.RefNotes = append(res.RefNotes, "S8: deliverables/report-engine.md")
	return res, nil
}

// buildS8ReportMarkdown v10.0.2（P0-06）：数据驱动 S8 报告——数字全部来自结构化查询，
// 每条发现引用证据 ID（可追溯），失败/缺数如实呈现。
func (o *Orchestrator) buildS8ReportMarkdown(task *EngineTask, m *EngineMetrics) string {
	var b strings.Builder
	p, _ := o.store.GetProject(task.ProjectID)
	b.WriteString("# 渗透测试报告（S8 正式报告 · 引擎数据驱动）\n\n")
	b.WriteString("> 本报告由 E5 报告引擎从领域事实源结构化生成；数字与证据引用可追溯。\n\n")
	fmt.Fprintf(&b, "- 项目: %s\n- 目标: %s\n- 执行档: %s\n- 报告生成: %s\n\n",
		task.ProjectID, p.Target, p.ExecutionProfile, time.Now().Format("2006-01-02 15:04:05"))
	b.WriteString("## 一、统计摘要\n\n")
	fmt.Fprintf(&b, "| 指标 | 数量 |\n|---|---|\n| 发现总数 | %d |\n| 确证 | %d |\n| 疑似 | %d |\n| 资产 | %d |\n| 覆盖单元 | %d |\n| 证据 | %d |\n\n",
		m.FindingsTotal, m.FindingsConfirmed, m.FindingsSuspect, m.AssetsTotal, m.CoverageUnits, m.EvidenceTotal)
	b.WriteString("## 二、发现明细\n\n")
	fs, ferr := o.DomainRepo().ListFindings(task.ProjectID)
	if ferr != nil {
		b.WriteString(fmt.Sprintf("> 发现读取失败（如实呈现）：%v\n\n", ferr))
	} else if len(fs) == 0 {
		b.WriteString("> 本项目无发现记录。\n\n")
	} else {
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, f.Severity, f.Title)
			fmt.Fprintf(&b, "- 置信度: %s\n- 阶段: %s\n", f.Confidence, f.Stage)
			if f.Detail != "" {
				fmt.Fprintf(&b, "- 详情: %s\n", truncateText(f.Detail, 200))
			}
			if len(f.EvidenceIDs) > 0 {
				fmt.Fprintf(&b, "- 证据引用: %s\n", strings.Join(f.EvidenceIDs, ", "))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("## 三、证据对账\n\n")
	b.WriteString(fmt.Sprintf("- 证据总数: %d（引用完整性经 ENG-08 自校验；伪造引用不得落盘）\n\n", m.EvidenceTotal))
	b.WriteString("## 四、修复建议\n\n")
	b.WriteString("- 高危确证项：按漏洞类别映射修复基线优先处置（注入→参数化查询；越权→服务端鉴权；弱口令→策略+MFA）。\n")
	b.WriteString("- 疑似项：补充确证四件套（前置/POC/影响/反证）后再定级。\n")
	b.WriteString("- 全部建议与数据可追溯；本报告不包含 S9 复测内容（按交付范围排除）。\n\n")
	return b.String()
}

// engineMetrics 事实源结构化统计（E5 专用；与 keyFigures 同源口径）。
func (o *Orchestrator) engineMetrics(projectID string) EngineMetrics {
	// v9.6.4（方案 V1.0 §2.3 单一报告数据源）：E5 快照委托 keyFigures（与对账门/
	// 上下文块/API 四处一套统计——独立实现即口径漂移，终审交叉核对实锤）。
	kf := o.keyFigures(projectID)
	toInt := func(v any) int {
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		}
		return 0
	}
	return EngineMetrics{
		FindingsTotal:     toInt(kf["findings"]),
		FindingsConfirmed: toInt(kf["findings_confirmed"]),
		FindingsSuspect:   toInt(kf["findings_suspect"]),
		CoverageUnits:     toInt(kf["coverage_units"]),
		AssetsTotal:       toInt(kf["assets"]),
		EvidenceTotal:     toInt(kf["evidence_files"]),
	}
}
func (e *reportingEngine) Validate(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return validateWithRefs(e.Name(), task, result)
}

// validateEngineResult 通用结果校验：引擎/任务标识在案即 OK（存在性核验；内容级校验
// 由确定性收口门承担——C27/C31/对账门族）。
func validateEngineResult(name string, result *EngineResult) (*ValidationResult, error) {
	if result == nil {
		return &ValidationResult{OK: false, Issues: []string{"结果为空"}}, nil
	}
	var issues []string
	if result.Engine != name {
		issues = append(issues, "引擎标识与执行者不符")
	}
	if strings.TrimSpace(result.TaskID) == "" {
		issues = append(issues, "任务标识缺失")
	}
	// v9.4.0（方案 V1.0 §3.5 ENG-08）：内容级校验——Status 合法性 + 证据引用存在性。
	switch result.Status {
	case "", "succeeded", "denied", "blocked":
	default:
		issues = append(issues, "非法 Status: "+result.Status)
	}
	return &ValidationResult{OK: len(issues) == 0, Issues: issues}, nil
}

// validateWithRefs v9.4.0：内容级校验（ENG-08）——基础校验 + EV 引用存在性
//（经 task.Gateway 的证据账本；网关 nil 时跳过引用校验——ENG-07 由 Execute 拦截）。
func (e *assetEngine) validateWithRefs(task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	return validateWithRefs(e.Name(), task, result)
}

// validateWithRefs 共享实现（引擎名由调用方显式传入——委托链不丢标识）。
func validateWithRefs(engineName string, task *EngineTask, result *EngineResult) (*ValidationResult, error) {
	vr, _ := validateEngineResult(engineName, result)
	if vr == nil || !vr.OK || task == nil || task.Gateway == nil || task.Gateway.o == nil {
		return vr, nil
	}
	if issues := task.Gateway.o.validateEvidenceRefs(task.ProjectID, result.EvidenceRefs); len(issues) > 0 {
		vr.OK = false
		vr.Issues = append(vr.Issues, issues...)
	}
	return vr, nil
}

// validateEvidenceRefs 证据引用存在性校验（ENG-08）：EV- 编号必须在引擎证据账本真实在案。
// 需要账本访问——由各引擎 Validate 实现经 task.Gateway 调用（nil 网关时跳过，ENG-07 另行拦截）。
func (o *Orchestrator) validateEvidenceRefs(projectID string, refs []string) []string {
	var issues []string
	evIDs := map[string]bool{}
	if evs, err := o.store.ListEvidence(projectID); err == nil {
		for _, e := range evs {
			evIDs[e.ID] = true
		}
	}
	for _, r := range refs {
		if strings.HasPrefix(r, "EV-") && !evIDs[r] {
			issues = append(issues, "证据引用不存在: "+r+"（伪造引用不得标记完成）")
		}
	}
	return issues
}

// liveProjectID 引擎任务→项目 ID（契约层经 Gateway 委托时使用项目身份）。
func (o *Orchestrator) liveProjectID(task *EngineTask) string {
	return task.ProjectID
}

// ctxCancelled v10.0.1（P0-04）：任务上下文是否已取消。
func ctxCancelled(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}
