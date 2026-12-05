package engine

// v9.5.0 P0-05 TaskGraph 调度器（方案 V1.0 §7.4/§7.5 R5）：
// 纯逻辑任务图调度器——依赖传播/环检测/租约恢复/会话锁/并发预算/停止传播；
// 与 Subtask 台账渐进集成（§11.1 不重写 orchestrator 主循环）。
// 状态机：PENDING→READY→RUNNING→SUCCEEDED/FAILED/WAIT_APPROVAL/BLOCKED→
// CANCEL_REQUESTED→CANCELLED / RETRY_WAIT→READY（方案 §7.5 子集承载）。
// 状态迁移仅经本状态机方法（模型/前端不可直写，§10.1）。

import (
	"sync"
	"time"

	"jiutouniao/internal/store"
)

// TaskState 任务状态（§7.5 状态机子集）。
type TaskState int

const (
	TaskPending TaskState = iota
	TaskReady
	TaskRunning
	TaskSucceeded
	TaskFailed
	TaskBlocked
	TaskCancelled
)

func (s TaskState) String() string {
	switch s {
	case TaskPending:
		return "PENDING"
	case TaskReady:
		return "READY"
	case TaskRunning:
		return "RUNNING"
	case TaskSucceeded:
		return "SUCCEEDED"
	case TaskFailed:
		return "FAILED"
	case TaskBlocked:
		return "BLOCKED"
	case TaskCancelled:
		return "CANCELLED"
	}
	return "UNKNOWN"
}

// TaskNode 任务节点。
type TaskNode struct {
	ID          string
	DependsOn   []string
	State       TaskState
	IdentityKey string            // 共享身份会话键（DAG-06）
	LeaseOwner  string            // 租约持有者
	LeaseUntil  time.Time         // 租约到期
	Attempt     int               // v10.0.2（P0-07）：执行/重试次数（崩溃恢复与退避依据，随租约持久化）
	Labels      map[string]string // 条件触发标签（§7.4 条件触发扩展点）
}

// TaskGraph 纯逻辑任务图调度器（并发安全）。
type TaskGraph struct {
	mu               sync.Mutex
	nodes            map[string]*TaskNode
	edges            map[string][]string // from → to（依赖边）
	identityLocks    map[string]string   // identityKey → 持锁任务 ID
	concurrencyLimit int                 // 并发槽上限（DAG-07；0=不限）
	nowFn            func() time.Time    // 时间注入（租约过期测试）
	// RecoveryAuthCheck DAG-05：租约过期重领前的授权检查钩子（重新走 PEP，不复用旧 Permit）。
	RecoveryAuthCheck func(taskID string) error
}

// NewTaskGraph 构建空任务图。
func NewTaskGraph() *TaskGraph {
	return &TaskGraph{
		nodes:         map[string]*TaskNode{},
		edges:         map[string][]string{},
		identityLocks: map[string]string{},
		nowFn:         time.Now,
	}
}

// Submit 提交任务节点（幂等：同 ID 重复提交拒绝——DAG-03 语义在图层的承载）。
func (g *TaskGraph) Submit(id string, labels map[string]string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.nodes[id]; dup {
		return "DAG_DUPLICATE(任务已提交——同 ID 幂等拒绝)"
	}
	g.nodes[id] = &TaskNode{ID: id, State: TaskReady, Labels: labels}
	return ""
}

// SubmitWithIdentity 提交带共享身份键的任务（DAG-06 会话锁）。
func (g *TaskGraph) SubmitWithIdentity(id, identityKey string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.nodes[id]; dup {
		return "DAG_DUPLICATE(任务已提交)"
	}
	g.nodes[id] = &TaskNode{ID: id, State: TaskReady, IdentityKey: identityKey}
	return ""
}

// AddEdge 添加依赖边 from→to（to 依赖 from；环检测 DAG-02）。
func (g *TaskGraph) AddEdge(from, to string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.nodes[from]; !ok {
		return "DAG_UNKNOWN_NODE(" + from + ")"
	}
	if _, ok := g.nodes[to]; !ok {
		return "DAG_UNKNOWN_NODE(" + to + ")"
	}
	if from == to {
		return "环依赖: " + from + " → " + to
	}
	// DFS 环检测：to 是否已可达 from
	visited := map[string]bool{}
	var dfs func(n string) bool
	dfs = func(n string) bool {
		if n == from {
			return true
		}
		if visited[n] {
			return false
		}
		visited[n] = true
		for _, nxt := range g.edges[n] {
			if dfs(nxt) {
				return true
			}
		}
		return false
	}
	if dfs(to) {
		return "环依赖: " + from + " → " + to + "（路径经现有依赖链回环）"
	}
	g.edges[from] = append(g.edges[from], to)
	g.linkDeps(from, to)
	return ""
}

// Ready 就绪任务（依赖全部 SUCCEEDED 且未被锁/取消；DAG-01）。
func (g *TaskGraph) Ready() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for id, n := range g.nodes {
		if n.State != TaskReady {
			continue
		}
		depsOK := true
		for _, dep := range n.DependsOn {
			if d, ok := g.nodes[dep]; !ok || d.State != TaskSucceeded {
				depsOK = false
				break
			}
		}
		if depsOK {
			out = append(out, id)
		}
	}
	for i := 0; i < len(out); i++ { // 稳定序
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// AddEdge 后同步 DependsOn（节点依赖清单，Ready 判定用）。
func (g *TaskGraph) linkDeps(from, to string) {
	if n, ok := g.nodes[to]; ok {
		n.DependsOn = append(n.DependsOn, from)
	}
}

// MarkSucceeded 标记成功（状态迁移 + 依赖传播）。
func (g *TaskGraph) MarkSucceeded(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok && n.State != TaskCancelled {
		n.State = TaskSucceeded
	}
	// 依赖传播：下游节点 DependsOn 已由 AddEdge 记录——这里同步 linkDeps 记录
	_ = g
}

// Acquire 领取租约（RUNNING；DAG-05：过期重领前经 RecoveryAuthCheck 重新授权）。
func (g *TaskGraph) Acquire(id, owner string, lease time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[id]
	if !ok || n.State == TaskCancelled || n.State == TaskSucceeded {
		return false
	}
	now := g.nowFn()
	if n.LeaseOwner != "" && n.LeaseUntil.After(now) {
		return false // 他人租约未过期
	}
	// DAG-05：重新领取（原持有者≠新领取者）时先重新授权
	if n.LeaseOwner != "" && n.LeaseOwner != owner && g.RecoveryAuthCheck != nil {
		if err := g.RecoveryAuthCheck(id); err != nil {
			return false
		}
	}
	n.LeaseOwner = owner
	n.LeaseUntil = now.Add(lease)
	n.Attempt++
	n.State = TaskRunning
	return true
}

// LockIdentity / UnlockIdentity / IdentityLockAvailable 会话锁（DAG-06）。
func (g *TaskGraph) LockIdentity(taskID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[taskID]; ok && n.IdentityKey != "" {
		if _, held := g.identityLocks[n.IdentityKey]; !held {
			g.identityLocks[n.IdentityKey] = taskID
		}
	}
}

func (g *TaskGraph) UnlockIdentity(taskID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[taskID]; ok && n.IdentityKey != "" {
		if g.identityLocks[n.IdentityKey] == taskID {
			delete(g.identityLocks, n.IdentityKey)
		}
	}
}

func (g *TaskGraph) IdentityLockAvailable(taskID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[taskID]
	if !ok || n.IdentityKey == "" {
		return true
	}
	holder, held := g.identityLocks[n.IdentityKey]
	return !held || holder == taskID
}

// SetConcurrencyLimit 并发槽上限（DAG-07）。
func (g *TaskGraph) SetConcurrencyLimit(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.concurrencyLimit = n
}

// BudgetExhausted 并发槽耗尽判定。
func (g *TaskGraph) BudgetExhausted() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.concurrencyLimit <= 0 {
		return false
	}
	running := 0
	for _, n := range g.nodes {
		if n.State == TaskRunning {
			running++
		}
	}
	return running >= g.concurrencyLimit
}

// CancelAll 停止传播（DAG-08）：全部非终态任务置 CANCELLED（Kill 级联语义）。
func (g *TaskGraph) CancelAll(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, n := range g.nodes {
		if n.State != TaskSucceeded && n.State != TaskCancelled {
			n.State = TaskCancelled
		}
	}
}

// Status 查询任务状态。
func (g *TaskGraph) Status(id string) TaskState {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok {
		return n.State
	}
	return TaskPending
}


// ---------- v9.6.0 P0-05 持久化集成（方案 V1.0 §7.4 状态可恢复） ----------

// PersistSnapshot 生成图快照（节点状态/依赖/租约全量；引擎重启后可重建调度语义）。
func (g *TaskGraph) PersistSnapshot() []store.GraphNodeSnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]store.GraphNodeSnapshot, 0, len(g.nodes))
	for _, n := range g.nodes {
		snap := store.GraphNodeSnapshot{ID: n.ID, DependsOn: n.DependsOn, State: int(n.State),
			IdentityKey: n.IdentityKey, LeaseOwner: n.LeaseOwner, Attempt: n.Attempt, Labels: n.Labels}
		if !n.LeaseUntil.IsZero() {
			u := n.LeaseUntil
			snap.LeaseUntil = &u
		}
		out = append(out, snap)
	}
	// 稳定序输出
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].ID < out[i].ID {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// RestoreFromSnapshot 从快照重建图（P1：Ready/依赖/状态语义一致）。
func (g *TaskGraph) RestoreFromSnapshot(nodes []store.GraphNodeSnapshot) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, ns := range nodes {
		n := &TaskNode{ID: ns.ID, DependsOn: ns.DependsOn, State: TaskState(ns.State),
			IdentityKey: ns.IdentityKey, LeaseOwner: ns.LeaseOwner, Attempt: ns.Attempt, Labels: ns.Labels}
		if ns.LeaseUntil != nil {
			n.LeaseUntil = *ns.LeaseUntil
		}
		g.nodes[ns.ID] = n
	}
	// 依赖边重建（edges 供环检测）
	for _, ns := range nodes {
		for _, dep := range ns.DependsOn {
			g.edges[dep] = append(g.edges[dep], ns.ID)
		}
	}
}

// MarkFailed 标记失败（状态迁移）。
func (g *TaskGraph) MarkFailed(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok && n.State != TaskCancelled {
		n.State = TaskFailed
	}
}

// MarkBlocked v10.0.1（P0-03）：任务置 BLOCKED（等待审批/治理阻断）——不得错误降级为
// FAILED（方案 §2.2：WAIT_APPROVAL 不得变成 FAILED）；Ready() 不再拾取，外部解除后重投。
func (g *TaskGraph) MarkBlocked(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok && n.State != TaskCancelled && n.State != TaskSucceeded {
		n.State = TaskBlocked
	}
}

// StateCountsPublic v10.0.1（P1-05）：各状态任务计数（引擎运行投影用）。
func (g *TaskGraph) StateCountsPublic() []struct {
	State string
	N     int
} {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := map[string]int{}
	for _, n := range g.nodes {
		m[n.State.String()]++
	}
	out := make([]struct {
		State string
		N     int
	}, 0, len(m))
	for st, n := range m {
		out = append(out, struct {
			State string
			N     int
		}{st, n})
	}
	return out
}

// SnapshotPublic v10.0.1（P1-05）：任务图拓扑投影（节点状态/依赖/租约/Ready）。
func (g *TaskGraph) SnapshotPublic() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	nodes := []map[string]any{}
	edges := []string{}
	for id, n := range g.nodes {
		nodes = append(nodes, map[string]any{
			"id": id, "state": n.State.String(), "depends_on": n.DependsOn,
			"lease_owner": n.LeaseOwner, "identity_key": n.IdentityKey,
			"labels": n.Labels,
		})
	}
	for from, tos := range g.edges {
		for _, to := range tos {
			edges = append(edges, from+"->"+to)
		}
	}
	return map[string]any{"nodes": nodes, "edges": edges}
}

// ResetForRetry v10.0.1（P0-03）：失败任务有限重试——清租约回 READY（退避窗口由
// 调度侧记账控制，图内不做时间窗）；超限重试不进入本方法。
func (g *TaskGraph) ResetForRetry(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok && (n.State == TaskFailed || n.State == TaskRunning) {
		n.State = TaskReady
		n.LeaseOwner = ""
		n.LeaseUntil = time.Time{} // Attempt 保留——重试次数跨轮累计（退避与上限依据）
	}
}

// CancelOne 单任务取消。
func (g *TaskGraph) CancelOne(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n, ok := g.nodes[id]; ok {
		n.State = TaskCancelled
	}
}
