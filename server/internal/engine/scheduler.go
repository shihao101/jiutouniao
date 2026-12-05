package engine

// v10.0.1 P0-03（方案 §2.2 R02）Scheduler 生命周期修复：
//   ① 死锁修复：Worker 检测到停止条件后直接 return 自行退出（原实现 Worker 在自身
//      goroutine 内调用 StopScheduler 等待自身 doneCh——永久死锁泄漏，TestWA 锁定）。
//      登记表清理由 Worker defer 自理；外部停止只负责 close(stopCh) 并等待退出。
//   ② stopOnce 幂等：StopScheduler/PropagateKill/schedulerStopAll 并发重复调用不 panic
//      不双重 close（TestWB 锁定）。
//   ③ 消费闭环：RunSchedulerOnce 执行前 Acquire 租约（并发 Worker 恰一个成功）、
//      Plan/Execute 错误不再静默、结果必须经 Engine.Validate（TestWC 锁定）。

import (
	"context"
	"sync"
	"time"
)

// schedulerEntry 每个 project 一个 Worker 实例。
type schedulerEntry struct {
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// stop 幂等关闭停止通道（并发安全；重复调用无副作用）。
func (e *schedulerEntry) stop() {
	e.stopOnce.Do(func() { close(e.stopCh) })
}

// StartScheduler 启动项目级后台 Scheduler（定时轮询 Ready 节点并调度执行）。
// 如果 Scheduler 已在运行则幂等返回。项目 Kill 时 Worker 自行退出并清理登记。
func (o *Orchestrator) StartScheduler(projectID string, interval time.Duration) {
	o.tgMu.Lock()
	if o.schedulers == nil {
		o.schedulers = map[string]*schedulerEntry{}
	}
	if _, running := o.schedulers[projectID]; running {
		o.tgMu.Unlock()
		return // 幂等
	}
	entry := &schedulerEntry{stopCh: make(chan struct{}), doneCh: make(chan struct{})}
	o.schedulers[projectID] = entry
	o.tgMu.Unlock()

	go func() {
		// ① 退出自清理：无论停止原因（外部停止/killed/服务关闭），Worker 退出时
		//    从登记表摘除自己并关闭 doneCh——外部等待者绝不等待已死锁的自身。
		defer func() {
			o.tgMu.Lock()
			if cur, ok := o.schedulers[projectID]; ok && cur == entry {
				delete(o.schedulers, projectID)
			}
			o.tgMu.Unlock()
			close(entry.doneCh)
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-entry.stopCh:
				return // ① 只退出，不调用 StopScheduler（不自等待）
			case <-ticker.C:
				// 检查项目是否已被熔断——直接 return（①）
				if p, err := o.store.GetProject(projectID); err == nil && p.Status == "killed" {
					return
				}
				o.RunSchedulerOnce(projectID)
			}
		}
	}()
}

// StopScheduler 优雅停止项目 Scheduler（幂等；等待 Worker 真正退出）。
func (o *Orchestrator) StopScheduler(projectID string) {
	o.tgMu.Lock()
	entry, ok := o.schedulers[projectID]
	if ok {
		delete(o.schedulers, projectID)
	}
	o.tgMu.Unlock()
	if ok {
		entry.stop()
		<-entry.doneCh // 等待 Worker 退出（Worker 不再自等待，此处必然可达）
	}
}

// PropagateKillStopsScheduler v9.9.0：熔断时自动停止 Scheduler（幂等）。
// Kill 链与 Worker 的 killed 自检双保险：无论谁先触发，退出路径唯一。
func (o *Orchestrator) PropagateKillStopsScheduler(projectID string) {
	o.StopScheduler(projectID)
}

// autoSchedulerRunning 检查项目 Scheduler 是否在运行。
func (o *Orchestrator) autoSchedulerRunning(projectID string) bool {
	o.tgMu.Lock()
	defer o.tgMu.Unlock()
	_, ok := o.schedulers[projectID]
	return ok
}

// schedulerStopAll 停止全部 Scheduler（引擎关闭时调用；并发安全，幂等不双重 close）。
func (o *Orchestrator) schedulerStopAll() {
	o.tgMu.Lock()
	entries := make([]*schedulerEntry, 0, len(o.schedulers))
	for _, e := range o.schedulers {
		entries = append(entries, e)
	}
	o.schedulers = map[string]*schedulerEntry{}
	o.tgMu.Unlock()
	for _, e := range entries {
		e.stop()
	}
	for _, e := range entries {
		<-e.doneCh
	}
}

// schedulerWorkerOwner 当前消费租约的 Worker 归属标识（RunSchedulerOnce 使用）。
func schedulerWorkerOwner(projectID string) string {
	return "scheduler-" + projectID
}

// projectRunCtx v10.0.1（P0-03/P0-04）：调度任务的项目上下文——killed 即取消态
//（引擎执行经 taskCtx 继承，Kill 级联可达 in-flight tick）。
func (o *Orchestrator) projectRunCtx(projectID string) context.Context {
	if p, err := o.store.GetProject(projectID); err == nil && p.Status == "killed" {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	return context.Background()
}
