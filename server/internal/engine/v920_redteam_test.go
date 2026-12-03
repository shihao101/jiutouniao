package engine

// v9.2.0 红队任务链路治理回归测试（方案《九头鸟智能体深度优化改造方案》§13 v9.2 行/§6.3）：
//   红队模式不等于关闭限制——持久化、横向路径和高影响动作必须是显式的独立授权任务，
//   不能因项目启用红队执行档就自动获得所有后续动作的授权（§6.3 原文）。
//   RT-1 任务卡结构化：类别（persistence/lateral/privesc/impact）×目标级授权×时间窗×
//       最大影响×证据要求×停止条件×审批绑定（P0-03 参数摘要同款）。
//   RT-2 治理门：redteam 档 L2 高影响动作无有效任务卡 → RT_CARD_REQUIRED 确定性拒绝；
//       有 active 卡（类别匹配+未过期）放行；production_safe 不受影响（既有存在性证明链）。
//   隔离靶场演练（§13 v9.2）依赖独立环境，如实顺延。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func v920Orch(t *testing.T, profile string) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v888WithApprover(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V920", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", ExecutionProfile: profile, Status: "paused",
		AutoApprove: "engine"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestV920RedTeamTaskStore RT-1：任务卡 CRUD 与状态机（pending_approval/active/expired/consumed/cancelled）。
func TestV920RedTeamTaskStore(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	id, err := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: p.ID, Stage: "s6",
		Category: "lateral", Target: "10.0.0.0/24", ActionDigest: "d-lat-1",
		TimeWindow: "2026-12-03 02:00-04:00", MaxImpact: "只读枚举+标记文件，禁数据修改",
		EvidenceReq: "横向路径图+逐主机枚举证据", StopCondition: "发现业务数据即停"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetRedTeamTask(p.ID, id)
	if got.Status != "pending_approval" || got.Category != "lateral" {
		t.Fatalf("初始 pending_approval: %+v", got)
	}
	got.Status = "active"
	_ = st.UpsertRedTeamTask(got)
	// 过期判定
	past := time.Now().Add(-time.Hour)
	got.ExpiresAt = &past
	if !RedTeamTaskExpired(got) {
		t.Fatal("过期时间已到应判定 expired")
	}
	_ = o
}

// TestV920RecordRTCardTool RT-1：record_rt_card 建卡（审批联动）与非法类别拒绝。
func TestV920RecordRTCardTool(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// ① 非法类别拒绝
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"recon","target":"10.0.0.0/24","max_impact":"只读"}`))
	if !strings.Contains(got, "category") {
		t.Fatalf("① 非法类别应拒绝: %s", truncateText(got, 200))
	}
	// ② 合法建卡 → pending_approval 卡 + 审批工单留痕
	got = o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","action_digest":"d-lat-9",
		  "time_window":"02:00-04:00","max_impact":"只读枚举+标记文件",
		  "evidence_req":"横向路径图","stop_condition":"发现业务数据即停","reason":"S6 横向路径评估授权任务"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("② 合法建卡应成功: %s", truncateText(got, 260))
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	if len(tasks) != 1 || tasks[0].Status != "pending_approval" || tasks[0].ApprovalID == "" {
		t.Fatalf("② 建卡应 pending_approval 且绑定审批工单: %+v", tasks)
	}
	// ③ 审批批准 → 卡 active（联动）
	if err := o.approver.Decide(tasks[0].ApprovalID, true, "tester"); err != nil {
		t.Fatalf("③ 人工批准应成功: %v", err)
	}
	got2, _ := st.GetRedTeamTask(p.ID, tasks[0].ID)
	if got2.Status != "active" {
		t.Fatalf("③ 批准后卡应 active: %+v", got2)
	}
}

// TestV920RedTeamGateRequiresCard RT-2：redteam 档 L2 高影响动作无有效卡 → RT_CARD_REQUIRED。
func TestV920RedTeamGateRequiresCard(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// ① 无卡：横向动作被拒（红队档不自动授权后续动作）
	verdict, why := o.approver.engineAdjudicate(p.ID, "横向移动：从主机 A pivot 到内网段", "L2")
	if verdict != "denied" || !strings.Contains(why, "RT_CARD_REQUIRED") {
		t.Fatalf("① 红队档无卡横向动作应 RT_CARD_REQUIRED: %v %s", verdict, why)
	}
	// ② 建卡+批准 → 放行
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","action_digest":"d-lat-2",
		  "max_impact":"探测枚举","reason":"横向授权任务"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("② 建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	if err := o.approver.Decide(tasks[0].ApprovalID, true, "tester"); err != nil {
		t.Fatal(err)
	}
	verdict, why = o.approver.engineAdjudicate(p.ID, "横向移动到 10.0.0.31：pivot 探测枚举 摘要 d-lat-2", "L2")
	if verdict != "approved" {
		t.Fatalf("② 有 active 卡应放行: %v %s", verdict, why)
	}
	// ③ 卡过期 → 重新拒绝（§6.3 时间窗语义）
	got3, _ := st.GetRedTeamTask(p.ID, tasks[0].ID)
	past := time.Now().Add(-time.Hour)
	got3.ExpiresAt = &past
	_ = st.UpsertRedTeamTask(got3)
	verdict, why = o.approver.engineAdjudicate(p.ID, "横向移动到 10.0.0.31：pivot 探测枚举 摘要 d-lat-2", "L2")
	if verdict != "denied" || !strings.Contains(why, "RT_OUTSIDE_WINDOW") {
		t.Fatalf("③ 过期卡不得放行: %v %s", verdict, why)
	}
}

// TestV920ProductionSafeUnaffected RT-2：production_safe 档同动作走既有存在性证明链，零影响。
func TestV920ProductionSafeUnaffected(t *testing.T) {
	o, _, p := v920Orch(t, "production_safe")
	verdict, why := o.approver.engineAdjudicate(p.ID, "横向路径基线枚举（存在性证明，无害回显）", "L2")
	if verdict != "approved" || !strings.Contains(why, "EXISTENCE_PROOF") {
		t.Fatalf("production_safe 存在性证明链不应受任务卡门影响: %v %s", verdict, why)
	}
}

// TestV920RTCardSchemaVisible RT-1：任务卡工具模型侧可见（§7.1 Tool Contract）。
func TestV920RTCardSchemaVisible(t *testing.T) {
	o, _, _ := v920Orch(t, "redteam")
	for _, td := range o.toolDefs() {
		if td.Name == "record_rt_card" {
			return
		}
	}
	t.Fatal("record_rt_card 工具应在册（红队任务卡模型侧可见）")
}
