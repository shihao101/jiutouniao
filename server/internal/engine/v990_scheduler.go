package engine

// v9.9.0 R02 TaskGraph 生产 Scheduler/Worker（方案 V1.1 §4.2/§4.3）：
//   StartScheduler：启动后台定时轮询 Worker（每 interval 扫描项目全部阶段图
//   Ready 节点→路由引擎 Execute→状态写回→持久化）。
//   StopScheduler：优雅停止（通知 Worker 退出）。
//   PropagateKillToTaskGraphs 熔断时自动停止 Scheduler。
//   与 RunSchedulerOnce 共享同一消费逻辑（Worker 定时调用该函数）。

import (
	"time"
)

// schedulerEntry 每个 project 一个 Worker 实例。
type schedulerEntry struct {
	stopCh chan struct{}
	doneCh chan struct{}
}

// StartScheduler 启动项目级后台 Scheduler（定时轮询 Ready 节点并调度执行）。
// 如果 Scheduler 已在运行则幂等返回。项目 Kill 时自动停止。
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
		defer close(entry.doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-entry.stopCh:
				return
			case <-ticker.C:
				// 检查项目是否已被熔断
				if p, err := o.store.GetProject(projectID); err == nil && p.Status == "killed" {
					o.StopScheduler(projectID)
					return
				}
				o.RunSchedulerOnce(projectID)
			}
		}
	}()
}

// StopScheduler 优雅停止项目 Scheduler。
func (o *Orchestrator) StopScheduler(projectID string) {
	o.tgMu.Lock()
	entry, ok := o.schedulers[projectID]
	if ok {
		delete(o.schedulers, projectID)
	}
	o.tgMu.Unlock()
	if ok && entry.stopCh != nil {
		close(entry.stopCh)
		<-entry.doneCh // 等待 Worker 退出
	}
}

// PropagateKillStopsScheduler v9.9.0：熔断时自动停止 Scheduler。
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

// schedulerStopAll 停止全部 Scheduler（引擎关闭时调用）。
func (o *Orchestrator) schedulerStopAll() {
	o.tgMu.Lock()
	ids := make([]string, 0, len(o.schedulers))
	for id := range o.schedulers {
		ids = append(ids, id)
	}
	entries := make([]*schedulerEntry, 0, len(o.schedulers))
	for _, e := range o.schedulers {
		entries = append(entries, e)
	}
	o.tgMu.Unlock()
	for _, e := range entries {
		close(e.stopCh)
	}
	for _, e := range entries {
		<-e.doneCh
	}
}
