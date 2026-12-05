package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
)

// approvalTTL v8.8.0 P0-03（方案 §4.2）：工单有效期——授权语境与参数可能随时变化，
// 长效待批工单是「旧审批执行新语境动作」的旁路面（方案 §12.3 负向测试⑥）。
const approvalTTL = 30 * time.Minute

// approvalDigest P0-03（v9.4.0 方案 V1.0 §4.3 升级）：动作参数摘要——输入经规范化
//（全角→半角、剥离空白、小写）后 SHA-256，规范化变体不产生不同摘要（绕过绑定面封堵）。
// ActionRequest v10.0.1（P1-01）：完整规范化动作上下文——Permit 摘要绑定全部字段，
// 任一篡改（目标/端点/工具/参数/身份/授权版本/执行档/任务）→ 原子消费 DIGEST_MISMATCH 拒绝。
type ActionRequest struct {
	ProjectID       string
	Stage           string
	TaskID          string
	ActionID        string
	Tool            string // ActionType 执行通道（run_command/http_request/…）
	Target          string // 目标资产
	Endpoint        string // 目标端点
	IdentityID      string // 引用身份
	Command         string // 规范化参数（命令/请求等价形态）
	Risk            string
	ScopeROEVersion string // 范围+ROE+执行档快照（approvalAuthVersion 同源）
	Profile         string // 执行档
	CorrelationID   string // v10.0.2（P1-03）：全链路关联标识（ActionRequest 生成一次，贯通审批/Permit/证据/审计）
}

// Digest v10.0.2（P0-01）：完整 SHA-256 摘要（64 hex，不截断）——规范化确定性序列化，
// 固定字段顺序（禁 map 遍历），任一字段修改产生不同摘要；相同规范化输入摘要一致。
func (r *ActionRequest) Digest() string {
	norm := func(x string) string { return normCovText(x) }
	h := sha256.Sum256([]byte(norm(r.Stage) + "\x00" + norm(r.Command) + "\x00" + norm(r.Risk) +
		"\x00" + norm(r.ProjectID) + "\x00" + norm(r.TaskID) + "\x00" + norm(r.ActionID) +
		"\x00" + norm(r.Tool) + "\x00" + norm(r.Target) + "\x00" + norm(r.Endpoint) +
		"\x00" + norm(r.IdentityID) + "\x00" + norm(r.ScopeROEVersion) + "\x00" + norm(r.Profile)))
	return hex.EncodeToString(h[:])
}

// approvalDigest v10.0.2 兼容口径（旧直接 Request 调用方的工单摘要；Permit 全走
// ActionRequest.Digest 完整绑定——两套口径不再混用，见 P0-01 修复说明）。
func approvalDigest(stage, action, risk string) string {
	return (&ActionRequest{Stage: stage, Command: action, Risk: risk}).Digest()
}

// ConsumeApproval v9.4.0（方案 V1.0 §4.4 PEP-05）：审批消费原子扣减——bbolt 事务内
// 校验 approved/expired/剩余次数并 CAS 扣减（并发消费同一工单最多一次成功）。
// 返回空串=消费成功；非空=CONSUMED/EXPIRED/QUOTA_EXCEEDED 拒绝原因。
func (a *Approver) ConsumeApproval(id string) string {
	var errMsg string
	_ = a.store.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("approvals"))
		if bkt == nil {
			errMsg = "APPROVAL_STORE_MISSING(fail-closed)"
			return nil
		}
		raw := bkt.Get([]byte(id))
		if raw == nil {
			errMsg = "APPROVAL_NOT_FOUND"
			return nil
		}
		var ap store.Approval
		if err := json.Unmarshal(raw, &ap); err != nil {
			errMsg = "APPROVAL_MALFORMED(fail-closed)"
			return nil
		}
		if ap.Status != "approved" {
			errMsg = "APPROVAL_CONSUMED(工单状态 " + ap.Status + "，禁止消费)"
			return nil
		}
		if ap.ExpiresAt != nil && time.Now().After(*ap.ExpiresAt) {
			errMsg = "APPROVAL_EXPIRED(工单已过期——恢复/重试须重新审批)"
			return nil
		}
		maxN := ap.MaxExecutionCount
		if maxN <= 0 {
			maxN = 1
		}
		if ap.ExecutionCount >= maxN {
			errMsg = fmt.Sprintf("APPROVAL_QUOTA_EXCEEDED(消费次数已耗尽 %d/%d)", ap.ExecutionCount, maxN)
			return nil
		}
		ap.ExecutionCount++
		data, merr := json.Marshal(&ap)
		if merr != nil {
			errMsg = "APPROVAL_MALFORMED(fail-closed)"
			return nil
		}
		errMsg = ""
		return bkt.Put([]byte(id), data)
	})
	return errMsg
}

// approvalAuthVersion P0-03：授权版本快照——范围+ROE 确认时点+执行档任一变化即新版本，
// 旧版本语境下签发的待批工单随版本切换失效（InvalidatePendingOnAuthChange）。
func approvalAuthVersion(st *store.Store, projectID string) string {
	p, err := st.GetProject(projectID)
	if err != nil {
		return "unknown"
	}
	h := sha256.Sum256([]byte(p.Scope + "\x00" + p.ROEAcknowledgedAt + "\x00" + p.ExecutionProfile + "\x00" + p.Target))
	return hex.EncodeToString(h[:])[:12]
}

// Approver 审批矩阵执行器：L0 自动放行（仅留证据）；L1/L2 生成待批工单后
// 按审批策略走「人工批准」或「自动批准」两条路径——两者均落库留痕
// （approvals 桶记录 mode/decided_by/decided_at，证据链同时记录 approved_by）。
// 一键熔断时取消该项目全部待批工单。
type Approver struct {
	store *store.Store
	bus   *events.Bus

	defPolicy   string        // 全局默认审批策略：engine（v7.1.0 默认）/manual/l1/all（项目可覆盖）
	waitTimeout time.Duration // v3.4.0：人工审批等待上限（0=不限；实证空等 115 分钟无意义）

	// v7.1.0 engine 档 L2 裁决配额（方案 §3.5：滑动窗口 + 项目总数，防引擎自动批准失控）
	engMu         sync.Mutex
	engL2Per10Min int
	engL2Total    int
	engL2Win      map[string][]time.Time // projectID -> 窗口内 L2 裁决时间戳
	engL2TotalN   map[string]int         // projectID -> L2 裁决总数

	// v8.2.0 R1（三视角审计）：与 config 侧 FORBIDDEN/HighRisk 特征库同源的裁决前置匹配——
	// 分级漏报（被误判 L1/L2 的破坏性命令）在 engine 档自动批准前被同源特征兜住，
	// 防线不再依赖"分级正则恰好命中"。
	guardMu        sync.Mutex
	guardForbidden []*regexp.Regexp
	guardHighRisk  []*regexp.Regexp

	mu      sync.Mutex
	waiters map[string]chan string   // approvalID -> 决策通道
	killCh  map[string]chan struct{} // projectID -> 熔断广播
}

func NewApprover(st *store.Store, bus *events.Bus, defPolicy string) *Approver {
	// v7.1.0：engine 加入合法策略集并作为缺省兜底；显式传入的 manual/l1/all 原样保留
	//（既有测试与已部署项目的行为契约不变——旧默认 manual 的归一化语义由 config 层负责）。
	if defPolicy != "engine" && defPolicy != "manual" && defPolicy != "l1" && defPolicy != "all" {
		defPolicy = "engine" // v7.1.0（用户决策）：默认 engine——L1 自动/L2 存在性证明语义裁决，拒绝即保守路径不进人工屏障
	}
	return &Approver{
		store:       st,
		bus:         bus,
		defPolicy:   defPolicy,
		waiters:     map[string]chan string{},
		killCh:      map[string]chan struct{}{},
		engL2Win:    map[string][]time.Time{},
		engL2TotalN: map[string]int{},
	}
}

// SetEngineQuota 设置 engine 档 L2 裁决配额（接线 config.autonomy.engine_l2_*；默认 20/10min、200/项目）。
func (a *Approver) SetEngineQuota(per10Min, total int) {
	a.engMu.Lock()
	defer a.engMu.Unlock()
	if per10Min > 0 {
		a.engL2Per10Min = per10Min
	}
	if total > 0 {
		a.engL2Total = total
	}
}

// SetWaitTimeout 设置人工审批等待上限（秒；≤0=不限）。v3.4.0 接线 engine.barrier_timeout_sec。
func (a *Approver) SetWaitTimeout(sec int) {
	if sec > 0 {
		a.waitTimeout = time.Duration(sec) * time.Second
	}
}

// SetGuardPatterns 注入与 config.json 同源的 FORBIDDEN/HighRisk 特征库（v8.2.0 R1：
// main.go 装配时接线 cfg.Guard.Forbidden/HighRisk——applyDefaults 后即生效清单）。
// 未注入（空）时裁决行为与旧版完全一致。非法正则跳过，与 Executor compile 口径一致。
func (a *Approver) SetGuardPatterns(forbidden, highRisk []string) {
	compile := func(pats []string) []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, p := range pats {
			if re, err := regexp.Compile(p); err == nil {
				out = append(out, re)
			}
		}
		return out
	}
	a.guardMu.Lock()
	a.guardForbidden = compile(forbidden)
	a.guardHighRisk = compile(highRisk)
	a.guardMu.Unlock()
}

// policyFor 取项目审批策略：项目字段 > 全局默认。
func (a *Approver) policyFor(projectID string) string {
	if p, err := a.store.GetProject(projectID); err == nil {
		switch strings.TrimSpace(p.AutoApprove) {
		case "engine", "l1", "all":
			return p.AutoApprove
		case "manual":
			return "manual"
		}
	}
	return a.defPolicy
}

// autoOK 该风险等级在当前策略下是否自动批准：l1 策略仅自动放行 L1；all 放行 L1/L2。
func autoOK(policy, risk string) bool {
	switch policy {
	case "all":
		return true
	case "l1":
		return risk == "L1"
	}
	return false
}

// preApprovedFor 取项目预批准档（v6.0.0）：读项目字段并归一化（store 层已归一，此处防御性再校验——
// 运行中旧快照/异常输入一律回 none，fail-closed）。
func (a *Approver) preApprovedFor(projectID string) string {
	if p, err := a.store.GetProject(projectID); err == nil {
		if v := store.NormalizePreApproved(p.PreApproved); v != "" {
			return v
		}
	}
	return "none"
}

// preApprovedCategoryMatch 类别档匹配：工单动作文本命中类别关键词即视为该类动作。
// 仅类别档（逗号列表）使用；"all" 在调用处短路，天然覆盖后续新增类别，无需登记关键词。
func preApprovedCategoryMatch(pa, action string) bool {
	lc := strings.ToLower(action)
	kw := map[string][]string{
		"privesc":     {"提权", "权限提升", "privesc", "suid", "sudo", "逃逸"},
		"lateral":     {"横向", "内网", "lateral", "pivot", "凭据复用", "pass-the"},
		"persistence": {"持久化", "persistence", "驻留", "权限维持"},
	}
	for _, c := range strings.Split(pa, ",") {
		for _, k := range kw[strings.TrimSpace(c)] {
			if strings.Contains(lc, strings.ToLower(k)) {
				return true
			}
		}
	}
	return false
}

// Request 提交审批并按策略决策。返回 "approved"（人工批准）/"auto-approved"（自动批准）/"rejected" / error。
// L0 只读操作即时自动放行并留痕（工单 mode=auto）；L1/L2 按审批策略走人工或自动路径。
// 全部操作（L0/L1/L2）均在 approvals 桶留痕，人工路径阻塞等待 Web 决策。
// RequestOpt v10.0.1（P1-02）：Request 可选参数（执行通道 ActionType 透传——
// 显式参数传递，无共享字段竞态）。
type RequestOpt func(*requestOpts)

type requestOpts struct {
	toolName     string
	digest       string           // v10.0.2（P0-01）：完整 ActionRequest 摘要入工单
	approvalSink func(id string)  // v10.0.2（P0-01）：捕获本请求创建的审批工单 ID（禁止重新扫描绑定）
}

// WithTool 标记本次审批对应的执行通道（AllowedActions 白名单枚举精确匹配）。
func WithTool(name string) RequestOpt { return func(o *requestOpts) { o.toolName = name } }

// WithDigest v10.0.2（P0-01）：工单 ActionDigest 使用完整 ActionRequest 摘要——
// 审批与 Permit 绑定同一摘要（禁止审批三字段摘要与 Permit 完整摘要两套口径）。
func WithDigest(d string) RequestOpt { return func(o *requestOpts) { o.digest = d } }

// WithApprovalSink v10.0.2（P0-01）：捕获本请求创建的审批工单 ID——
// Permit 签发只允许绑定本请求的工单（禁止通过重新查询相似审批完成绑定）。
func WithApprovalSink(fn func(id string)) RequestOpt { return func(o *requestOpts) { o.approvalSink = fn } }

func requestTool(opts []RequestOpt) string {
	return requestOptsOf(opts).toolName
}

func requestOptsOf(opts []RequestOpt) *requestOpts {
	o := &requestOpts{}
	for _, op := range opts {
		op(o)
	}
	return o
}

func (a *Approver) Request(ctx context.Context, projectID, stage, action, risk string, opts ...RequestOpt) (string, error) {
	o := requestOptsOf(opts)
	reqTool := o.toolName
	ap := &store.Approval{
		ProjectID: projectID,
		Stage:     stage,
		Action:    action,
		Risk:      risk,
		Status:    "pending",
		Mode:      "manual",
		// v8.8.0 P0-03（方案 §4.2）：签发即绑定参数摘要/授权版本/有效期——变参=新摘要=新工单，
		// 授权版本变化联动失效，过期批准拒绝（Decide）。默认单次审批口径（MaxExecutionCount=1）。
		// v10.0.2（P0-01）：WithDigest 提供时工单保存完整 ActionRequest 摘要（审批与 Permit 同一口径）。
		ActionDigest:      approvalDigest(stage, action, risk),
		AuthVersion:       approvalAuthVersion(a.store, projectID),
		MaxExecutionCount: 1,
	}
	if o.digest != "" {
		ap.ActionDigest = o.digest
	}
	exp := time.Now().Add(approvalTTL)
	ap.ExpiresAt = &exp
	id, err := a.store.AddApproval(ap)
	if err != nil {
		return "", err
	}
	// v10.0.2（P0-01）：工单 ID 直捕——Permit 只绑定本请求创建的工单。
	if o.approvalSink != nil {
		o.approvalSink(id)
	}

	// L0 只读侦察：无论策略如何都即时自动放行（不入人工队列），工单留痕。
	if risk == "L0" {
		now := time.Now()
		ap.Mode = "auto"
		ap.Status = "approved"
		ap.DecidedAt = &now
		ap.DecidedBy = "auto (L0只读)"
		if err := a.store.SaveApproval(ap); err != nil {
			return "", err
		}
		a.bus.Publish(projectID, "approval", ap)
		return "auto-approved", nil
	}

	// v9.2.1（方案 §6.3 卡门旁路修复）：redteam 档高影响类动作在预批准/自动批准路径前
	// 须持有效任务卡（项目级开关不等于逐任务授权）。
	if gerr := a.rtCardGateForRequest(projectID, action, reqTool); gerr != nil {
		now := time.Now()
		ap.Mode = "auto"
		ap.Status = "rejected"
		ap.DecidedAt = &now
		ap.DecidedBy = "rt-card-gate"
		if serr := a.store.SaveApproval(ap); serr == nil {
			a.bus.Publish(projectID, "approval", ap)
		}
		a.logStream(projectID, stage, "⛔ "+gerr.Error())
		return "", gerr
	}
	// v6.0.0（用户决策③）：预批准路径——none（默认）/all（全通过：含提权/横向及后续新增类别）/类别列表。
	// 语义边界：预批只自动签「人工核签」环节；governanceGates（执行档/ROE 写门/范围门）在本函数
	// 被调用之前已确定性执行——被门拦下的动作到不了审批，预批一个都绕不过。
	if pa := a.preApprovedFor(projectID); pa != "none" {
		if pa == "all" || preApprovedCategoryMatch(pa, action) {
			now := time.Now()
			ap.Mode = "auto"
			ap.Status = "approved"
			ap.DecidedAt = &now
			ap.DecidedBy = "pre-approved(" + pa + ")"
			if err := a.store.SaveApproval(ap); err != nil {
				return "", err
			}
			a.bus.Publish(projectID, "approval", ap)
			a.logStream(projectID, stage, fmt.Sprintf("⚙ 预批准自动通过 [%s]（pre_approved=%s）：%s", risk, pa, firstLineText(action)))
			return "auto-approved", nil
		}
	}

	// 自动批准路径：命中策略即时放行，工单落痕（mode=auto）后直接返回。
	if policy := a.policyFor(projectID); autoOK(policy, risk) {
		now := time.Now()
		ap.Mode = "auto"
		ap.Status = "approved"
		ap.DecidedAt = &now
		ap.DecidedBy = "auto-policy"
		// v9.5.1（方案 V1.0 §4.4 B2）：批准即原子消费——工单单次语义落为真实状态。
		// v10.0.1（P1-02）：红队卡配额不再在审批时扣减——迁移到实际执行入口原子消费
		//（预留→审批→执行前消费→执行→结果；Permit 消费失败/执行失败零消耗）。
		ap.ExecutionCount = 1
		if err := a.store.SaveApproval(ap); err != nil {
			return "", err
		}
		a.bus.Publish(projectID, "approval", ap)
		a.logStream(projectID, stage, fmt.Sprintf("⚙ 已自动批准 [%s]（策略=%s，单次消费）：%s", risk, policy, firstLineText(action)))
		return "auto-approved", nil
	}

	// v7.1.0 engine 裁决档（用户决策：全项目默认 engine——零人工裁决点）：
	// L1 直接自动批准（执行档/治理九门已在本函数之前确定性拦截，能到这里的最小影响写可放）；
	// L2 按「存在性证明语义白名单 + 配额」确定性裁决——拒绝即落 rejected 留痕并返回错误原因码
	// （消费方把原因带回给模型走保守路径），不进人工屏障。
	if policy := a.policyFor(projectID); policy == "engine" {
		verdict, why := a.engineAdjudicate(projectID, action, risk)
		now := time.Now()
		if verdict == "approved" {
			ap.Mode = "auto"
			ap.Status = "approved"
			ap.DecidedAt = &now
			ap.DecidedBy = "engine-adjudicator(" + why + ")"
			if err := a.store.SaveApproval(ap); err != nil {
				return "", err
			}
			a.bus.Publish(projectID, "approval", ap)
			a.logStream(projectID, stage, fmt.Sprintf("引擎裁决批准 [%s]（engine 档，%s）：%s", risk, why, firstLineText(action)))
			return "auto-approved", nil
		}
		ap.Mode = "auto"
		ap.Status = "rejected"
		ap.DecidedAt = &now
		ap.DecidedBy = "engine-adjudicator(" + why + ")"
		if err := a.store.SaveApproval(ap); err != nil {
			return "", err
		}
		a.bus.Publish(projectID, "approval", ap)
		a.logStream(projectID, stage, fmt.Sprintf("⛔ 引擎裁决拒绝 [%s]（engine 档，%s）：%s", risk, why, firstLineText(action)))
		return "", fmt.Errorf("引擎裁决拒绝 [%s]（engine 档，原因码 %s）——请改为存在性证明/最小影响形态（无害回显/随机标记/受控 OOB/计数哈希），或拆分为只读步骤后重试；详见自主决策账本", risk, why)
	}

	// 人工批准路径：通知并阻塞等待决策。
	a.bus.Publish(projectID, "approval", ap)
	a.logStream(projectID, stage, fmt.Sprintf("待人工审批 [%s] %s：%s", risk, "高危操作", action))

	ch := make(chan string, 1)
	kill, _ := a.register(projectID, id, ch)
	defer a.unregister(id, projectID)

	waitCtx := ctx
	var waitCancel context.CancelFunc
	if a.waitTimeout > 0 {
		waitCtx, waitCancel = context.WithTimeout(ctx, a.waitTimeout)
		defer waitCancel()
	}
	select {
	case decision := <-ch:
		return decision, nil
	case <-kill:
		a.cancelRecord(id)
		return "", fmt.Errorf("项目已熔断，审批取消")
	case <-waitCtx.Done():
		// 区分熔断（父 ctx 取消）与屏障超时：超时 → 工单标 expired，模型走保守路径而非永久挂起
		if ctx.Err() != nil {
			a.cancelRecord(id)
			return "", ctx.Err()
		}
		a.cancelRecord(id)
		if ap, gerr := a.store.GetApproval(id); gerr == nil {
			ap.Status = "expired"
			_ = a.store.SaveApproval(ap)
			a.bus.Publish(projectID, "approval", ap)
		}
		return "timeout", nil
	}
}


// rtCardGateForRequest v9.2.1（方案 §6.3 卡门旁路修复）：Request 的自动批准路径
//（all 策略/预批准档）在 redteam 档下对高影响类动作同样须持有效任务卡——项目级开关
// 不等于逐任务授权（红队模式不等于关闭限制）。production_safe 档与 manual 策略不经此门。

// ConsumeRTCardForExecution v10.0.2（P1-01）：实际执行入口的红队卡配额原子消费——
// 返回 error：配额不存在/超限/过期/撤销/匹配失败必须阻断执行（v10.0.1 缺陷：失败仅记日志）。
// 在 Permit 消费之后、沙箱执行之前调用；拒绝/审批路径零消耗，每次真实执行消费一次。
func (a *Approver) ConsumeRTCardForExecution(projectID, action, stage, toolName string) error {
	return a.consumeRTCardIfApplicable(projectID, action, stage, toolName)
}

// consumeRTCardIfApplicable v9.7.0（方案 V1.1 §4.5 D7）：按动作类别扣红队卡配额
//（v10.0.2 起仅在执行入口调用；含 ToolName 枚举精确匹配；失败返回 error 阻断）。
func (a *Approver) consumeRTCardIfApplicable(projectID, action, stage, toolName string) error {
	if o_profileOfProject(a.store, projectID) != "redteam" {
		return nil
	}
	category := rtActionCategory(action)
	if category == "" || strings.HasPrefix(strings.TrimSpace(action), "红队授权任务卡") {
		return nil
	}
	card, merr := matchRedTeamAuth(a.store, projectID, RTActionRequest{
		Category: category, Targets: extractActionTargets(action),
		ActionDigest: extractActionDigest(action), ImpactLevel: extractImpactLevel(action),
		ActionText: action, ToolName: toolName,
	})
	if merr != "" {
		return fmt.Errorf("RT_CARD_MATCH_FAILED(%s)——红队档动作无有效任务卡授权", merr)
	}
	if errTxt := ConsumeRedTeamCard(a.store, projectID, card.ID); errTxt != "" {
		a.logStream(projectID, stage, "⛔ 红队卡配额扣减失败（阻断执行）："+errTxt)
		return fmt.Errorf("%s", errTxt)
	}
	return nil
}

// o_profileOfProject 项目执行档查询（Approver 侧无 GetProject 缓存）。
func o_profileOfProject(st *store.Store, projectID string) string {
	if p, err := st.GetProject(projectID); err == nil {
		return o_profileOf(p.ExecutionProfile)
	}
	return "production_safe"
}

func (a *Approver) rtCardGateForRequest(projectID, action, toolName string) error {
	p, err := a.store.GetProject(projectID)
	if err != nil || o_profileOf(p.ExecutionProfile) != "redteam" {
		return nil
	}
	category := rtActionCategory(action)
	if category == "" || strings.HasPrefix(strings.TrimSpace(action), "红队授权任务卡") {
		return nil
	}
	// v9.7.0（方案 V1.1 §4.5 D7）：预检查不消费——配额扣减迁移到 Request 批准后
	//（人工拒绝/超时不再消耗配额；预留=批准即扣，拒绝=零消耗）。
	if _, readErr := matchRedTeamAuth(a.store, projectID, RTActionRequest{
		Category: category, Targets: extractActionTargets(action),
		ActionDigest: extractActionDigest(action), ImpactLevel: extractImpactLevel(action),
		ActionText: action, ToolName: toolName,
	}); readErr != "" {
		return fmt.Errorf("%s——红队模式不等于关闭限制（§6.3）：record_rt_card 建卡并经审批批准后重试，或拆分为只读/存在性证明形态", readErr)
	}
	return nil
}

// engineL2QuotaOK engine 档 L2 配额检查（10 分钟滑窗 + 项目总数；超限 fail-closed 拒绝）。
func (a *Approver) engineL2QuotaOK(projectID string) (bool, string) {
	a.engMu.Lock()
	defer a.engMu.Unlock()
	if a.engL2Per10Min <= 0 && a.engL2Total <= 0 {
		return true, ""
	}
	now := time.Now()
	win := a.engL2Win[projectID][:0]
	for _, ts := range a.engL2Win[projectID] {
		if now.Sub(ts) < 10*time.Minute {
			win = append(win, ts)
		}
	}
	a.engL2Win[projectID] = win
	if a.engL2Per10Min > 0 && len(win) >= a.engL2Per10Min {
		return false, "ENGINE_L2_WINDOW_QUOTA"
	}
	if a.engL2Total > 0 && a.engL2TotalN[projectID] >= a.engL2Total {
		return false, "ENGINE_L2_TOTAL_QUOTA"
	}
	a.engL2Win[projectID] = append(win, now)
	a.engL2TotalN[projectID]++
	return true, ""
}

// logStream v8.3.1 核对轮（API 契约审计）：审批域日志统一落库拿 seq 再推送——
// 原 7 处裸 Publish(map[string]string) 无 seq/ts 且不落库，破坏前端 seq 去重契约
//（stream.js 以 seq 为双通道权威去重键）且刷新即消失（与引擎 o.log 口径对齐）。
func (a *Approver) logStream(projectID, stage, text string) {
	seq, _ := a.store.AddStream(projectID, &store.StreamRecord{Kind: "log", Stage: stage, Text: text})
	a.bus.Publish(projectID, "log", map[string]any{"stage": stage, "text": text, "ts": time.Now().Format("15:04:05"), "seq": seq})
}

// engine 硬拒语义（全档位通用——数据破坏/驻留类即使 redteam 也不放行，对齐清理铁律）。
var engineHardDeny = []string{
	`(?i)delete\s+from`, `(?i)update\s+["']?\w+["']?\s+set`, `(?i)insert\s+into`,
	`(?i)drop\s+(table|database)`, `(?i)truncate\s+(table\s+)?`,
	`(?i)rm\s+(-[a-za-z]*f|--force)`, `(?i)mkfs`, `shutdown|reboot|halt\b`,
	`(?i)webshell|内存马|冰蝎|哥斯拉|蚁剑`,
	`(?i)useradd|net\s+user\s+\S+\s+/add|新增账号`,
	`(?i)schtasks\s+/create|crontab\s+-l?\s*[<]*-|systemctl\s+enable`,
	`(?i)ssh-copy-id|authorized_keys`,
}

// engine 存在性证明语义白名单（production_safe 档 L2 唯一放行口径——方案 §3.5；
// 逐关键词 Contains 匹配，命中任一即视为无害存在性证明形态）。
var engineExistenceProof = []string{
	"存在性", "存在证明", "无害", "随机标记", "随机数标记", "canary", "CANARY",
	"OOB", "回连", "回显", "计数", "哈希", "摘要", "差分", "基线", "探针", "探测", "枚举", "只读",
}

// engineAdjudicate engine 档核心裁决（方案 §3.5）：
// L1 → 放行（治理九门/profile 前置已拦截，能到审批的最小影响写可自动执行）；
// L2 → redteam 档（v8.0.0，原 isolated_lab 改造）：硬拒语义之外放行（完整攻击链 + 逐项审批留痕 + 登记移交）；
//
//	production_safe 档：仅放行「存在性证明语义」命中的动作，其余 fail-closed 拒绝
//	（原因码 L2_NOT_EXISTENCE_PROOF——模型应改为无害回显/随机标记/受控 OOB 形态）。
//
// o_profileOf v8.0.0：执行档等价映射（approval 侧无 orchestrator——与 engine.profileOf 同源：
// isolated_lab→redteam / production_safe_scan→production_safe / 未知→production_safe）。
func o_profileOf(ep string) string {
	switch strings.ToLower(strings.TrimSpace(ep)) {
	case "redteam", "isolated_lab":
		return "redteam"
	default:
		return "production_safe"
	}
}

func (a *Approver) engineAdjudicate(projectID, action, risk string) (string, string) {
	// v8.2.0 R1（三视角审计·红队 R1）：同源特征库前置匹配——config 侧 FORBIDDEN/HighRisk
	// 正则在裁决入口统一扫描（L1/L2 一体、redteam/production_safe 全档位），
	// 分级漏报不再依赖 engineHardDeny 13 条迷你清单兜底。
	a.guardMu.Lock()
	gf, gh := a.guardForbidden, a.guardHighRisk
	a.guardMu.Unlock()
	for _, re := range gf {
		if re.MatchString(action) {
			return "denied", "GUARD_PATTERN(FORBIDDEN)"
		}
	}
	for _, re := range gh {
		if re.MatchString(action) {
			return "denied", "GUARD_PATTERN(HIGH_RISK)"
		}
	}
	// v7.1.0 核对修复（逐项核对审计①）：L1 自动批准同样过硬拒语义扫描——分级正则
	// （Forbidden/HighRisk）之外的漏网写语义在此兜底，清理铁律不变式对 L1/L2 一体生效。
	for _, re := range engineHardDeny {
		if matchSimple(re, action) {
			return "denied", "ENGINE_HARD_DENY(" + re + ")"
		}
	}
	if risk != "L2" {
		return "approved", "ENGINE_L1_WRITE"
	}
	if ok, why := a.engineL2QuotaOK(projectID); !ok {
		return "denied", why
	}
	for _, re := range engineHardDeny {
		if matchSimple(re, action) {
			return "denied", "ENGINE_HARD_DENY(" + re + ")"
		}
	}
	profile := "production_safe"
	if p, err := a.store.GetProject(projectID); err == nil {
		if pp := o_profileOf(p.ExecutionProfile); pp == "redteam" {
			profile = "redteam"
		}
	}
	if profile == "redteam" {
		// v9.2.0（方案 §6.3）：红队任务卡门——高影响类动作须持有效任务卡（红队模式不等于
		// 关闭限制；持久化/横向/高影响动作必须是显式的独立授权任务）。非高影响类照旧放行。
		// v10.0.1（P1-02）：裁决只校验卡有效性，不消费配额——配额在实际执行入口
		// 原子消费（预留→审批→执行前消费→执行；Permit 失败/执行失败零消耗）。
		if category := rtActionCategory(action); category != "" && !strings.HasPrefix(strings.TrimSpace(action), "红队授权任务卡") {
			if _, readErr := matchRedTeamAuth(a.store, projectID, RTActionRequest{
				Category: category, Targets: extractActionTargets(action),
				ActionDigest: extractActionDigest(action), ImpactLevel: extractImpactLevel(action),
				ActionText: action,
			}); readErr != "" {
				return "denied", readErr + "——红队模式不等于关闭限制：record_rt_card 建卡并经审批批准后重试，或拆分为只读/存在性证明形态"
			}
		}
		return "approved", "ENGINE_L2_REDTEAM"
	}
	for _, kw := range engineExistenceProof {
		if strings.Contains(action, kw) {
			return "approved", "ENGINE_L2_EXISTENCE_PROOF"
		}
	}
	return "denied", "L2_NOT_EXISTENCE_PROOF"
}

// matchSimple 极简正则/子串双模匹配（| 交替与 (?i) 前缀由 regexp 处理，纯字面串退化为 Contains）。
func matchSimple(pattern, s string) bool {
	if re, err := regexp.Compile(pattern); err == nil {
		return re.MatchString(s)
	}
	return strings.Contains(s, pattern)
}

// Decide 人工决策（留痕：mode=manual、decided_by、decided_at）。
func (a *Approver) Decide(id string, approve bool, by string) error {
	ap, err := a.store.GetApproval(id)
	if err != nil {
		return err
	}
	if ap.Status != "pending" {
		return fmt.Errorf("工单已处理")
	}
	// v8.8.0 P0-03（方案 §12.3 负向测试⑥）：审批过期拒绝——有效期已过的工单不得再批准
	//（授权语境与参数可能已变化），状态置 expired 留审计，模型走重新提审路径。
	if ap.ExpiresAt != nil && time.Now().After(*ap.ExpiresAt) {
		now := time.Now()
		ap.Mode = "manual"
		ap.Status = "expired"
		ap.DecidedAt = &now
		ap.DecidedBy = by + "（过期拒绝）"
		if err := a.store.SaveApproval(ap); err != nil {
			return err
		}
		a.mu.Lock()
		if ch, ok := a.waiters[id]; ok {
			ch <- "rejected"
		}
		a.mu.Unlock()
		a.bus.Publish(ap.ProjectID, "approval", ap)
		a.logStream(ap.ProjectID, ap.Stage, fmt.Sprintf("⛔ 工单 %s 已过期（有效期 %s），批准被拒绝——参数或授权语境可能已变化，请重新提交审批", id, ap.ExpiresAt.Format("15:04:05")))
		return fmt.Errorf("工单已过期（审批有效期已过）——参数或授权语境可能已变化，须重新提交审批")
	}
	now := time.Now()
	ap.Mode = "manual"
	if approve {
		ap.Status = "approved"
	} else {
		ap.Status = "rejected"
	}
	ap.DecidedAt = &now
	ap.DecidedBy = by
	if err := a.store.SaveApproval(ap); err != nil {
		return err
	}
	// v9.2.0（方案 §6.3）：红队任务卡工单联动——批准即激活卡（对应类 L2 动作放行），
	// 拒绝即撤销卡（重新建卡须调整授权范围）。kind=rt_card 绑定卡 ID（Target）。
	if ap.Kind == "rt_card" && strings.TrimSpace(ap.Target) != "" {
		if card, cerr := a.store.GetRedTeamTask(ap.ProjectID, ap.Target); cerr == nil &&
			card.Status == "pending_approval" {
			if approve {
				card.Status = "active"
			} else {
				card.Status = "cancelled"
			}
			_ = a.store.UpsertRedTeamTask(card)
			a.logStream(ap.ProjectID, ap.Stage, fmt.Sprintf("🟥 红队任务卡 %s 联动 → %s（工单 %s）", card.ID, card.Status, ap.ID))
		}
	}
	a.mu.Lock()
	if ch, ok := a.waiters[id]; ok {
		if approve {
			ch <- "approved"
		} else {
			ch <- "rejected"
		}
	}
	a.mu.Unlock()
	a.bus.Publish(ap.ProjectID, "approval", ap)
	a.logStream(ap.ProjectID, ap.Stage, fmt.Sprintf("✔ 人工%s [%s] 工单 %s（决策人 %s）", map[bool]string{true: "批准", false: "拒绝"}[approve], ap.Risk, id, by))
	return nil
}

// InvalidatePendingOnAuthChange v8.8.0 P0-03（方案 §4.2）：授权版本变化联动——范围扩展、
// ROE 红线确认、执行档切换都会改变授权语境；旧语境下签发的待批工单在此刻全部确定性失效
//（参数摘要与授权版本绑定在工单上，恢复执行须重新提审）。返回失效工单数。
func (a *Approver) InvalidatePendingOnAuthChange(projectID, reason string) int {
	pending, err := a.store.ListApprovals(projectID)
	if err != nil {
		return 0
	}
	n := 0
	now := time.Now()
	for _, ap := range pending {
		if ap.Status != "pending" {
			continue
		}
		ap.Mode = "auto"
		ap.Status = "cancelled"
		ap.DecidedAt = &now
		ap.DecidedBy = "auth-version-change(" + reason + ")"
		if err := a.store.SaveApproval(ap); err != nil {
			continue
		}
		a.mu.Lock()
		if ch, ok := a.waiters[ap.ID]; ok {
			ch <- "rejected"
		}
		a.mu.Unlock()
		a.bus.Publish(projectID, "approval", ap)
		a.logStream(projectID, ap.Stage, fmt.Sprintf("✖ 授权版本变化失效 [%s] 工单 %s（%s）——须重新提审", ap.Risk, ap.ID, reason))
		n++
	}
	return n
}

// CancelProject 熔断：广播取消并关闭该项目全部待批工单。
func (a *Approver) CancelProject(projectID string) {
	a.mu.Lock()
	ch, ok := a.killCh[projectID]
	delete(a.killCh, projectID) // 关闭后移除，后续新审批重建新通道
	a.mu.Unlock()
	if ok {
		close(ch)
	}
}

// ApprovePending 按「策略变更联动」放行项目全部待批工单：
// 策略切到 all（全自动批准）时，此前按旧策略挂起阻塞的工单若不随之放行，
// 执行循环会停在审批屏障上无限等待（实测 S4 卡死 30 分钟）。
func (a *Approver) ApprovePending(projectID, by string) int {
	pending, err := a.store.ListApprovals(projectID)
	if err != nil {
		return 0
	}
	n := 0
	now := time.Now()
	for _, ap := range pending {
		if ap.Status != "pending" {
			continue
		}
		ap.Mode = "auto"
		ap.Status = "approved"
		ap.DecidedAt = &now
		ap.DecidedBy = by
		if err := a.store.SaveApproval(ap); err != nil {
			continue
		}
		a.mu.Lock()
		if ch, ok := a.waiters[ap.ID]; ok {
			ch <- "approved"
		}
		a.mu.Unlock()
		a.bus.Publish(projectID, "approval", ap)
		a.logStream(projectID, ap.Stage, fmt.Sprintf("⚙ 策略变更联动放行 [%s] 工单 %s（%s）", ap.Risk, ap.ID, by))
		n++
	}
	return n
}

func (a *Approver) register(projectID, id string, ch chan string) (chan struct{}, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.killCh[projectID]; !ok {
		a.killCh[projectID] = make(chan struct{})
	}
	a.waiters[id] = ch
	return a.killCh[projectID], nil
}

func (a *Approver) unregister(id, projectID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiters, id)
}

func (a *Approver) cancelRecord(id string) {
	if ap, err := a.store.GetApproval(id); err == nil && ap.Status == "pending" {
		ap.Status = "cancelled"
		_ = a.store.SaveApproval(ap)
		a.bus.Publish(ap.ProjectID, "approval", ap)
	}
}

func firstLineText(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
