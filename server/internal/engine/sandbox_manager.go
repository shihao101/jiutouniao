package engine

// v10.0.1 P0-02（方案 §2.3 R03 / P0-02 工作包）统一 SandboxManager：
//   所有执行入口（run_command/run_async/install_tool/E3 引擎动作）统一经本管理器执行——
//   生命周期统一（Prepare→Run→Destroy）、清理失败强制留痕（SANDBOX_CLEANUP_FAILED）、
//   生产模式（sandbox_required）无 Runner fail-closed 拒绝、异步沙箱任务真异步
//   （立即返回 JobID，job 文件 running→finished/failed 按真实退出码）、Kill 级联取消。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"jiutouniao/internal/store"
)

// sandboxedOutput 统一执行结果。
type sandboxedOutput struct {
	stdout     string
	stderr     string
	exit       int
	viaSandbox bool
	err        error
}

// sandboxedExec 统一执行入口（P0-02）：
//   ① 生产模式（sandbox_required=true）且 Runner 未装配 → SANDBOX_FAIL_CLOSED 拒绝
//      （不允许 LocalExecutor 静默旁路；开发模式 sandbox_required=false 时回退本地执行器）。
//   ② Runner 已装配 → Prepare(taskID)→Run(argv)→Destroy 全生命周期；
//      Destroy 失败强制留痕（Evidence SANDBOX_CLEANUP_FAILED + 日志），不得静默。
func (o *Orchestrator) sandboxedExec(ctx context.Context, projectID, taskID, command string, timeoutSec int) sandboxedOutput {
	if o.cfg.Engine.SandboxRequired && o.sandbox == nil {
		return sandboxedOutput{err: fmt.Errorf("SANDBOX_FAIL_CLOSED(生产模式要求任务级隔离执行器，当前未装配——拒绝执行；请检查容器内 Docker CLI/Daemon 连接)")}
	}
	if o.sandbox == nil {
		// 开发模式：LocalExecutor 渐进迁移口径（文档明示，非静默旁路）
		res, rerr := o.exec.Run(ctx, projectID, command, timeoutSec)
		out := sandboxedOutput{}
		if res != nil {
			out.stdout, out.stderr, out.exit = res.Stdout, res.Stderr, res.ExitCode
		}
		out.err = rerr
		return out
	}
	runCtx := ctx
	if timeoutSec > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		defer cancel()
	}
	h, perr := o.sandbox.Prepare(runCtx, taskID, projectID)
	if perr != nil {
		return sandboxedOutput{err: fmt.Errorf("SANDBOX_PREPARE_FAILED(%v)", perr), viaSandbox: true}
	}
	stdout, stderr, exit, rerr := h.Run(runCtx, []string{"/bin/bash", "-c", command})
	if derr := h.Destroy(context.Background()); derr != nil {
		// 清理失败必须被发现（方案 P0-02：沙箱清理失败能够被发现）
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: projectID, Type: "command",
			Input: truncateText(command, 120), Output: "SANDBOX_CLEANUP_FAILED(" + truncateText(derr.Error(), 120) + ")",
			Risk: "L1", ApprovedBy: "sandbox-manager"})
		o.log(&store.Project{ID: projectID}, "sandbox", "⚠ 沙箱清理失败（taskID="+taskID+"）："+derr.Error())
	}
	return sandboxedOutput{stdout: stdout, stderr: stderr, exit: exit, viaSandbox: true, err: rerr}
}

// ---------- 异步沙箱任务（P0-02：run_async 真异步） ----------

// sbxAsyncJob 异步任务持久化结构（.async/job-<id>.json）。
type sbxAsyncJob struct {
	ID        string `json:"id"`
	Command   string `json:"command"`
	State     string `json:"state"` // running/finished/failed/cancelled
	ExitCode  int    `json:"exit_code"`
	Sandbox   bool   `json:"sandbox"`
	Error     string `json:"error,omitempty"`
	CleanErr  string `json:"cleanup_error,omitempty"`
	StartedAt string `json:"started_at"`
	EndedAt   string `json:"ended_at,omitempty"`
}

// sbxAsyncSandboxRun 启动真正的后台沙箱任务：
//   先写 job 文件 state=running 并立即返回 JobID（调用方不等待）；goroutine 内
//   Prepare→Run→按真实结果置 finished/failed/cancelled→Destroy→Evidence。
func (o *Orchestrator) sbxAsyncSandboxRun(p *store.Project, stageID, command, risk, approvedBy string, timeoutSec int) (string, error) {
	jobID := fmt.Sprintf("sbx-%d", time.Now().UnixNano()%1000000)
	// v10.0.3（BUG-006）：job 状态目录随配置 DataDir 绝对定位——原相对路径 projects/...
	// 依赖「cwd 恰为 DataDir 父目录」的隐式假设，自定义 data_dir 部署下状态文件写出
	// 数据目录之外且 poll_async 永远读不到（「未知 job id」实测复现）。
	asyncDir := filepath.Join(o.cfg.DataDir, p.ID, ".async")
	if err := os.MkdirAll(asyncDir, 0o750); err != nil {
		return "", err
	}
	job := sbxAsyncJob{ID: jobID, Command: command, State: "running", Sandbox: true,
		StartedAt: time.Now().Format("2006-01-02 15:04:05")}
	writeSbxJob(asyncDir, jobID, job)

	// v10.0.3（BUG-006 加固）：沙箱未装配时 fail-safe 落 failed 状态而非 goroutine nil-deref
	// 崩溃整个进程（toolRunAsync 分支保证仅在已装配时调用，此处为防御纵深）。
	if o.sandbox == nil {
		job.State, job.Error, job.EndedAt = "failed", "SANDBOX_NOT_ASSEMBLED", time.Now().Format("2006-01-02 15:04:05")
		writeSbxJob(asyncDir, jobID, job)
		return jobID, fmt.Errorf("SANDBOX_NOT_ASSEMBLED(异步沙箱执行器未装配)")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	o.registerSbxJob(p.ID, jobID, cancel)

	go func() {
		defer func() {
			o.unregisterSbxJob(p.ID, jobID)
			cancel()
		}()
		timeout := time.Duration(timeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 300 * time.Second
		}
		runCtx2, cancel2 := context.WithTimeout(runCtx, timeout)
		defer cancel2()
		h, perr := o.sandbox.Prepare(runCtx2, "async-"+jobID, p.ID)
		if perr != nil {
			job.State, job.Error, job.EndedAt = "failed", "SANDBOX_PREPARE_FAILED("+perr.Error()+")", time.Now().Format("2006-01-02 15:04:05")
			writeSbxJob(asyncDir, jobID, job)
			o.log(p, stageID, "⚠ 异步沙箱任务创建失败 job="+jobID+"："+perr.Error())
			return
		}
		stdout, stderr, code, rerr := h.Run(runCtx2, []string{"/bin/bash", "-c", command})
		if derr := h.Destroy(context.Background()); derr != nil {
			job.CleanErr = derr.Error()
			o.log(p, stageID, "⚠ 沙箱清理失败（job="+jobID+"）："+derr.Error())
		}
		switch {
		case runCtx.Err() != nil: // Kill 级联取消
			job.State, job.EndedAt = "cancelled", time.Now().Format("2006-01-02 15:04:05")
		case rerr != nil:
			job.State, job.Error, job.EndedAt = "failed", rerr.Error(), time.Now().Format("2006-01-02 15:04:05")
		default:
			job.State, job.ExitCode, job.EndedAt = "finished", code, time.Now().Format("2006-01-02 15:04:05")
		}
		writeSbxJob(asyncDir, jobID, job)
		_ = os.WriteFile(filepath.Join(asyncDir, "job-"+jobID+".log"), []byte(stdout+stderr), 0o640)
		// Evidence 生命周期留痕（异步沙箱任务完成/失败/取消）
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: stageID,
			Type: "command", Input: "[async-sbx] " + maskSensitiveText(command),
			Output: fmt.Sprintf("job=%s state=%s exit=%d sandbox=1", jobID, job.State, job.ExitCode),
			Risk: risk, ApprovedBy: approvedBy, ExitCode: job.ExitCode})
		o.log(p, stageID, fmt.Sprintf("🧫 异步沙箱任务完成 job=%s state=%s exit=%d", jobID, job.State, job.ExitCode))
	}()
	return jobID, nil
}

func writeSbxJob(dir, jobID string, job sbxAsyncJob) {
	raw, _ := json.Marshal(&job)
	_ = os.WriteFile(filepath.Join(dir, "job-"+jobID+".json"), raw, 0o640)
}

// registerSbxJob / unregisterSbxJob / killSbxJobs：Kill 级联取消登记表。
func (o *Orchestrator) registerSbxJob(projectID, jobID string, cancel context.CancelFunc) {
	o.sbxMu.Lock()
	defer o.sbxMu.Unlock()
	if o.sbxJobs == nil {
		o.sbxJobs = map[string]map[string]context.CancelFunc{}
	}
	if o.sbxJobs[projectID] == nil {
		o.sbxJobs[projectID] = map[string]context.CancelFunc{}
	}
	o.sbxJobs[projectID][jobID] = cancel
}

func (o *Orchestrator) unregisterSbxJob(projectID, jobID string) {
	o.sbxMu.Lock()
	defer o.sbxMu.Unlock()
	if m := o.sbxJobs[projectID]; m != nil {
		delete(m, jobID)
	}
}

// killSbxJobs Kill 级联：取消项目全部运行中异步沙箱任务（容器进程随 ctx 终止）。
// v10.0.2 复验修复（用户实报项目（ID 已脱敏））：o.sbxJobs 惰性初始化前 Kill 会在
// 此处 nil map 写入 panic——cancel 已执行而状态落库被跳过（操作停止但状态保持
// running，HTTP 层吞 panic），正是用户实报症状的根因。nil 防御修复。
func (o *Orchestrator) killSbxJobs(projectID string) {
	o.sbxMu.Lock()
	if o.sbxJobs == nil {
		o.sbxMu.Unlock()
		return
	}
	m := o.sbxJobs[projectID]
	delete(o.sbxJobs, projectID)
	o.sbxMu.Unlock()
	for _, cancel := range m {
		cancel()
	}
}

// ---------- v10.0.1（P1-05）Web 投影公共方法 ----------

// SandboxAssembled 沙箱执行器是否已装配（配置≠装配≠可执行，三层如实区分）。
func (o *Orchestrator) SandboxAssembled() bool { return o.sandbox != nil }

// TaskGraphPublic 阶段任务图拓扑投影（节点状态/依赖/租约/Ready 队列）。
func (o *Orchestrator) TaskGraphPublic(projectID, stage string) map[string]any {
	g := o.taskGraphFor(projectID, stage)
	if g == nil {
		return nil
	}
	return g.SnapshotPublic()
}

// EnginesRuntimePublic 五引擎运行投影：契约路由 + 各主责阶段任务图真实状态计数。
func (o *Orchestrator) EnginesRuntimePublic(projectID string) map[string]any {
	stageOwner := map[string][]string{
		"asset": {"s1", "s2"}, "strategy": {"s3"}, "verification": {"s4", "s5"},
		"attackpath": {"s6", "s7"}, "reporting": {"s8"},
	}
	engines := []map[string]any{}
	for _, id := range []string{"asset", "strategy", "verification", "attackpath", "reporting"} {
		stages := stageOwner[id]
		counts := map[string]int{}
		for _, st := range stages {
			g := o.taskGraphFor(projectID, st)
			if g == nil {
				continue
			}
			for _, c := range g.StateCountsPublic() {
				counts[c.State] += c.N
			}
		}
		engines = append(engines, map[string]any{"id": id, "stages": stages, "task_states": counts})
	}
	return map[string]any{"engines": engines}
}

// RTCardCreatePublic Web 建卡（与 record_rt_card 同治理语义：pending_approval + rt_card 工单联动）。
func (o *Orchestrator) RTCardCreatePublic(projectID, stage, category, target, reason, maxImpact, timeWindow string, allowedActions []string, evidenceReq, stopCondition string) (*store.RedTeamTask, error) {
	return RTCardCreateStore(o, o.store, projectID, stage, category, target, reason, maxImpact, timeWindow, allowedActions, evidenceReq, stopCondition)
}

// RTCardRevokePublic Web 撤销卡（active/pending → cancelled；撤销即失效，审计留痕）。
func (o *Orchestrator) RTCardRevokePublic(projectID, cardID string) error {
	card, err := o.store.GetRedTeamTask(projectID, cardID)
	if err != nil {
		return err
	}
	card.Status = "cancelled"
	return o.store.UpsertRedTeamTask(card)
}

// ---------- v10.0.1（P1-05）Store 直读投影（Web 侧 orchestrator 未装配时降级可用） ----------

// TaskGraphPublicFromStore 阶段任务图拓扑投影（快照直读；恢复语义与 loadTaskGraph 一致）。
func TaskGraphPublicFromStore(st *store.Store, projectID, stage string) map[string]any {
	snap, err := st.LoadTaskGraphSnapshot(projectID, stage)
	if err != nil {
		return nil
	}
	g := NewTaskGraph()
	if snap != nil {
		g.RestoreFromSnapshot(snap.Nodes)
	}
	return g.SnapshotPublic()
}

// EnginesRuntimeFromStore 五引擎运行投影（快照直读降级版）。
func EnginesRuntimeFromStore(st *store.Store, projectID string) map[string]any {
	stageOwner := map[string][]string{
		"asset": {"s1", "s2"}, "strategy": {"s3"}, "verification": {"s4", "s5"},
		"attackpath": {"s6", "s7"}, "reporting": {"s8"},
	}
	engines := []map[string]any{}
	for _, id := range []string{"asset", "strategy", "verification", "attackpath", "reporting"} {
		stages := stageOwner[id]
		counts := map[string]int{}
		for _, stg := range stages {
			snap, err := st.LoadTaskGraphSnapshot(projectID, stg)
			if err != nil || snap == nil {
				continue
			}
			g := NewTaskGraph()
			g.RestoreFromSnapshot(snap.Nodes)
			for _, c := range g.StateCountsPublic() {
				counts[c.State] += c.N
			}
		}
		engines = append(engines, map[string]any{"id": id, "stages": stages, "task_states": counts})
	}
	return map[string]any{"engines": engines}
}

// RTCardCreateStore Web 建卡核心（store 级；orchestrator 方法委托本函数——单一事实源）。
func RTCardCreateStore(o *Orchestrator, st *store.Store, projectID, stage, category, target, reason, maxImpact, timeWindow string, allowedActions []string, evidenceReq, stopCondition string) (*store.RedTeamTask, error) {
	card, errTxt := rtCardBuildStage(stage, category, target, reason, maxImpact, timeWindow, allowedActions, evidenceReq, stopCondition)
	if errTxt != "" {
		return nil, fmt.Errorf("%s", errTxt)
	}
	card.ProjectID = projectID
	id, err := st.AddRedTeamTask(card)
	if err != nil {
		return nil, err
	}
	card.ID = id
	// 审批工单联动（kind=rt_card 绑定卡 ID——人工批准即 active，拒绝即撤销）
	exp := time.Now().Add(30 * time.Minute)
	apID, aerr := st.AddApproval(&store.Approval{ProjectID: projectID, Stage: stage,
		Kind: "rt_card", Target: card.ID, Risk: "L2", Mode: "manual",
		Action: fmt.Sprintf("红队授权任务卡 %s：%s 类动作 @ %s（最大影响: %s）——批准即激活", id, category, target, orDash(maxImpact)),
		Status: "pending", RequestedAt: time.Now(), ExpiresAt: &exp})
	if aerr != nil {
		card.Status = "cancelled"
		_ = st.UpsertRedTeamTask(card)
		return nil, fmt.Errorf("审批工单创建失败，卡已撤销: %w", aerr)
	}
	card.ApprovalID = apID
	_ = st.UpsertRedTeamTask(card)
	return card, nil
}

// RTCardRevokeStore Web 撤销卡（store 级）。
func RTCardRevokeStore(st *store.Store, projectID, cardID string) error {
	card, err := st.GetRedTeamTask(projectID, cardID)
	if err != nil {
		return err
	}
	card.Status = "cancelled"
	return st.UpsertRedTeamTask(card)
}
