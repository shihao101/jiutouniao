package engine

// v9.5.2 交叉核对回归测试（v9.4.0/v9.5.0 消费链与判重链残余面）：
//   C1 ConsumeRedTeamCard 事务内过期/时间窗检查——match 与 consume 之间的过期竞态
//      与直接消费路径不得绕过时间窗（§5.3 RT-04 消费侧口径）。
//   C2 E2 下游任务判重——矩阵重复提交（回环重生成）不产生重复子任务（DAG-03 语义
//      在引擎写回路径的承载；修复前指纹拼 task.ID 破坏判重）。

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestC1ConsumeRejectsExpiredCard C1：事务内过期拒绝（match 后过期的竞态窗口闭合）。
func TestC1ConsumeRejectsExpiredCard(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","reason":"横向授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	card.MaxExecutionCount = 2
	card.Status = "active"
	_ = st.UpsertRedTeamTask(card)
	past := time.Now().Add(-time.Hour)
	card.ExpiresAt = &past
	_ = st.UpsertRedTeamTask(card)
	// 直接消费路径：过期卡拒绝（事务内校验，RT-04 消费侧口径）
	if errTxt := ConsumeRedTeamCard(st, p.ID, card.ID); errTxt == "" || !strings.Contains(errTxt, "RT_OUTSIDE_WINDOW") {
		t.Fatalf("C1 过期卡消费应拒绝: %s", errTxt)
	}
}

// TestC2E2DownstreamDedup C2：同矩阵 Payload 重复提交 → 下游子任务判重不重复。
func TestC2E2DownstreamDedup(t *testing.T) {
	o, _, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s3")
	mkTask := func(tid string) *EngineTask {
		return &EngineTask{ID: tid, ProjectID: p.ID, Stage: "s3", Target: p.Target,
			Gateway: &TaskGateway{o: o, ProjectID: p.ID},
			Payload: &EnginePayload{Cells: []CellSpec{
				{Endpoint: "/api/user", VulnClass: "越权", IdentityRef: "anonymous"}}}}
	}
	plan, _ := e.Plan(mkTask("T-E2-A"))
	res1, _ := e.Execute(mkTask("T-E2-A"), plan)
	if res1.Status != "succeeded" || len(res1.ChildTaskIDs) != 1 {
		t.Fatalf("首次矩阵生成应产生 1 下游任务: %+v", res1)
	}
	// 重复提交（不同 task.ID，同矩阵语义）→ 下游不重复
	res2, _ := e.Execute(mkTask("T-E2-B"), plan)
	if len(res2.ChildTaskIDs) != 0 {
		t.Fatalf("C2 重复矩阵提交不得生成重复下游任务（修复前指纹拼 task.ID 破坏判重），实得 %v", res2.ChildTaskIDs)
	}
}
