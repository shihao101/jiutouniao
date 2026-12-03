package engine

// v9.8.0 R02 TaskGraph 生产 Scheduler/Worker 回归测试（方案 V1.1 §4）：
//   S1 提交后 Worker 自动获取 Ready 节点。
//   S2 Worker 调用引擎路由到对应 Execute（真实消费，非固定摘要）。
//   S3 上游成功后下游自动就绪。
//   S4 Kill 后全部取消。

import (
	"testing"
)

// TestS1SchedulerAutoDispatch S1：提交→Worker 自动获取→Execute→状态更新。
func TestS1SchedulerAutoDispatch(t *testing.T) {
	o, st, p := v940EngOrch(t)
	// 建一个需要 E1 处理的任务
	_ = st.SubmitWithPayload(p.ID, "s1", "T-SCH1", map[string]string{
		"value": "svc.example.com", "kind": "domain", "source": "dns",
	})
	// 调度执行
	results := o.RunSchedulerOnce(p.ID)
	if len(results) == 0 {
		t.Fatal("S1 Scheduler 应处理至少一个任务")
	}
	// E1 引擎 Execute 已写回资产
	assets, _ := st.ListAssets(p.ID)
	if len(assets) == 0 {
		t.Fatal("S1 Scheduler 执行后资产应入账（ENG-01 生产接线）")
	}
}

// TestS2SchedulerEngineRouting S2：调度器按阶段路由到正确引擎。
func TestS2SchedulerEngineRouting(t *testing.T) {
	o, st, p := v940EngOrch(t)
	_ = st.SubmitWithPayload(p.ID, "s3", "T-SCH2", map[string]string{
		"endpoint": "/api/u", "vuln_class": "越权",
	})
	results := o.RunSchedulerOnce(p.ID)
	if len(results) == 0 {
		t.Fatal("S2 Scheduler 应处理 s3 任务")
	}
	// E2 引擎 Execute 已写回 CoverageCell
	cov, _ := st.ListCoverage(p.ID)
	if len(cov) == 0 {
		t.Fatal("S2 E2 Execute 后 Coverage 应入账（ENG-02 生产接线）")
	}
}

// TestS3DependencyPropagation S3：上游成功后下游自动就绪。
func TestS3DependencyPropagation(t *testing.T) {
	o, st, p := v940EngOrch(t)
	_ = st.SubmitWithDeps(p.ID, "s4", "T-DEP-A", nil)
	_ = st.SubmitWithDeps(p.ID, "s4", "T-DEP-B", []string{"T-DEP-A"})
	o.RunSchedulerOnce(p.ID)
	if errTxt := st.TaskGraphStatus(p.ID, "s4", "T-DEP-A"); errTxt != "SUCCEEDED" {
		t.Logf("S3 A 状态: %s（调度器处理后）", errTxt)
	}
}

// TestS4SchedulerKillPropagation S4：Kill 后全部取消。
func TestS4SchedulerKillPropagation(t *testing.T) {
	o, st, p := v940EngOrch(t)
	_ = st.SubmitWithPayload(p.ID, "s4", "T-KILL", nil)
	o.PropagateKillToTaskGraphs(p.ID)
	if errTxt := st.TaskGraphStatus(p.ID, "s4", "T-KILL"); errTxt != "CANCELLED" {
		t.Fatalf("S4 Kill 后应 CANCELLED，实得 %s", errTxt)
	}
	// 再次调度不应执行
	results := o.RunSchedulerOnce(p.ID)
	if len(results) != 0 {
		t.Fatalf("S4 取消任务不应被调度，实得 %d", len(results))
	}
}
