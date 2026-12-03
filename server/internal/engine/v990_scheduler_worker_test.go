package engine

// v9.9.0 R02 Scheduler 后台 Worker 回归测试（方案 V1.1 §4.2/§4.3）：
//   Start→后台定时轮询→消费 Ready→Execute→状态写回
//   Stop→优雅停止
//   Kill→立即停止+取消全部任务

import (
	"strings"
	"testing"
	"time"
)

func TestR02SchedulerStartStop(t *testing.T) {
	o, _, p := v940EngOrch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	// Start Scheduler
	o.StartScheduler(p.ID, 100*time.Millisecond)
	defer o.StopScheduler(p.ID)
	// 提交任务
	_ = o.store.SubmitWithPayload(p.ID, "s1", "T-SCH", map[string]string{
		"value": "auto.example.com", "kind": "domain", "source": "auto"})
	// 等待 Worker 消费（最多 3 秒）
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		assets, _ := o.store.ListAssets(p.ID)
		if len(assets) > 0 {
			return // Worker 消费成功，资产已写回
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Scheduler Worker 应在 3 秒内消费 Ready 任务并写回资产")
}

func TestR02SchedulerStopPreventsDispatch(t *testing.T) {
	o, _, p := v940EngOrch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	o.StartScheduler(p.ID, 100*time.Millisecond)
	o.StopScheduler(p.ID)
	// Stop 后提交任务——Worker 已停止不应消费
	_ = o.store.SubmitWithPayload(p.ID, "s1", "T-STOP", map[string]string{
		"value": "stopped.example.com", "kind": "domain"})
	time.Sleep(300 * time.Millisecond)
	assets, _ := o.store.ListAssets(p.ID)
	if len(assets) > 0 {
		t.Fatal("Stop 后 Worker 不应继续消费任务")
	}
}

func TestR02SchedulerKillImmediateStop(t *testing.T) {
	o, _, p := v940EngOrch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	o.StartScheduler(p.ID, 100*time.Millisecond)
	o.PropagateKillToTaskGraphs(p.ID)
	// Kill 后 Scheduler 应停止
	time.Sleep(200 * time.Millisecond)
	_ = o.store.SubmitWithPayload(p.ID, "s1", "T-AFTER-KILL", map[string]string{
		"value": "post-kill.example.com", "kind": "domain"})
	time.Sleep(300 * time.Millisecond)
	assets, _ := o.store.ListAssets(p.ID)
	for _, a := range assets {
		if strings.Contains(a.Detail, "post-kill") {
			t.Fatal("Kill 后 Scheduler 不应继续消费任务")
		}
	}
}
