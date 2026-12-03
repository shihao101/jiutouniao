package engine

// v8.8.0 任务指纹回归测试（方案《九头鸟智能体深度优化改造方案》§8.4 任务重复检测）：
// TaskFingerprint = 归一化任务身份哈希（目标×测试单元语义，stage 无关——方案 §8.4 指纹
// 字段不含阶段）。plan_subtasks 建档时逐项与项目内活跃子任务比对：同指纹任务确定性跳过
// 并提示复用/重开路径，压任务重复率（方案 §12.2：任务重复率持续下降）。
// 边界（落自实现裁决）：同阶段重进（回环重规划）由 v7.4.3 归档化重建承接——旧计划已整体
// 归档，重规划同题任务属兜底流程，指纹只对活跃子任务判重，不拦归档重规划。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v888FPProject(t *testing.T) (*Orchestrator, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-FP", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	return o, p
}

// TestV888TaskFingerprintInPlanDedup 同一计划内同指纹任务去重。
func TestV888TaskFingerprintInPlanDedup(t *testing.T) {
	o, p := v888FPProject(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token/阳性对照 差分"},
		          {"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token/阳性对照 差分"}]}`))
	if !strings.Contains(got, "已建立 1 项子任务计划") {
		t.Fatalf("同指纹任务应去重为 1 项，实得: %s", truncateText(got, 300))
	}
	if !strings.Contains(got, "指纹") {
		t.Fatalf("跳过应留指纹提示: %s", truncateText(got, 300))
	}
}

// TestV888TaskFingerprintCrossStageDedup 跨阶段活跃任务同指纹去重（方案 §8.4：指纹字段
// 不含 stage——同一测试单元在 S4 建过、S5 再建同题任务即重复）。
func TestV888TaskFingerprintCrossStageDedup(t *testing.T) {
	o, p := v888FPProject(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token/阳性对照 差分"}]}`))
	if !strings.Contains(got, "已建立 1 项子任务计划") {
		t.Fatalf("首次建档应成功: %s", truncateText(got, 200))
	}
	got = o.dispatch(context.Background(), p, "s5", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token/阳性对照 差分"}]}`))
	if !strings.Contains(got, "已建立 0 项子任务计划") {
		t.Fatalf("跨阶段同指纹任务应去重跳过，实得: %s", truncateText(got, 300))
	}
	if !strings.Contains(got, "复用") || !strings.Contains(got, "update_subtask") {
		t.Fatalf("跳过提示应给出复用/重开路径: %s", truncateText(got, 300))
	}
}

// TestV888TaskFingerprintArchiveReplanExempt 同阶段回环重规划豁免——旧计划归档后同题
// 任务可重建（v7.4.3 归档化重建语义不受指纹门影响）。
func TestV888TaskFingerprintArchiveReplanExempt(t *testing.T) {
	o, p := v888FPProject(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token/阳性对照 差分"}]}`))
	if !strings.Contains(got, "已建立 1 项子任务计划") {
		t.Fatalf("首次建档应成功: %s", truncateText(got, 200))
	}
	// 同阶段重建：旧计划归档，同题任务允许重建
	got = o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"重建判据"}]}`))
	if !strings.Contains(got, "已建立 1 项子任务计划") {
		t.Fatalf("归档化重建同题任务不应被指纹门拦截，实得: %s", truncateText(got, 300))
	}
}

// TestV888TaskFingerprintFinishedHint 终态任务同指纹跳过并提示复用其结果
//（方案 §8.4：新任务先判断历史证据是否有效——历史证据在库时引擎给出复用锚点）。
func TestV888TaskFingerprintFinishedHint(t *testing.T) {
	o, st, p := func() (*Orchestrator, *store.Store, *store.Project) {
		o, p := v888FPProject(t)
		return o, o.store, p
	}()
	if _, err := st.AddSubtask(&store.Subtask{ProjectID: p.ID, Stage: "s3", Title: "威胁建模 /api 支付面",
		Detail: "目标 /api 支付面威胁建模", Status: "finished", Result: "已产出攻击树 attack-tree.md"}); err != nil {
		t.Fatal(err)
	}
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"威胁建模 /api 支付面","detail":"目标 /api 支付面威胁建模"}]}`))
	if !strings.Contains(got, "已建立 0 项子任务计划") {
		t.Fatalf("终态任务同指纹应跳过，实得: %s", truncateText(got, 300))
	}
	if !strings.Contains(got, "finished") {
		t.Fatalf("跳过提示应指明历史任务状态: %s", truncateText(got, 300))
	}
}
