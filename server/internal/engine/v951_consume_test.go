package engine

// v9.5.1 交叉核对回归测试（v9.4.0/v9.5.0 两轮交付的四维核查）：
//   B1 §5.3 红队卡配额真实扣减——治理门匹配成功后必须原子消费（修复前匹配即放行、
//      配额字段盖章未扣减：同一张 max=1 卡可无限复用，精确授权形同虚设）。
//   B2 §4.4 审批批准即原子消费——Request 批准路径扣减 ExecutionCount（工单单次语义
//      落为真实状态；并发批准同一工单最多一次生效）。
//   B3 §8.4 DENY_BY_GATE 审计覆盖——治理门拦截路径同样写 AuditEvent（决策全路径贯通）。

import (
	"context"
	"strings"
	"sync"
	"testing"

	"jiutouniao/internal/store"
)

func TestB1CardConsumedOnGatePass(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// 建卡（digest 置空避免摘要绑定干扰；目标网段授权）
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","max_impact":"只读枚举","reason":"横向授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	card.ActionDigest = ""
	card.MaxExecutionCount = 2
	_ = st.UpsertRedTeamTask(card)
	if err := o.approver.Decide(card.ApprovalID, true, "tester"); err != nil {
		t.Fatal(err)
	}
	// v10.0.1（P1-02 新时序）：审批放行不扣卡（预留=校验）；配额在实际执行入口原子消费
	action := "横向移动到 10.0.0.31 执行枚举"
	decision, err := o.approver.Request(context.Background(), p.ID, "s6", action, "L2")
	if err != nil || decision == "" {
		t.Fatalf("第一次动作应放行: %v", err)
	}
	got2, _ := st.GetRedTeamTask(p.ID, card.ID)
	if got2.ConsumedCount != 0 {
		t.Fatalf("B1 新时序：审批放行必须零消耗（执行时消费），实得 %d/2", got2.ConsumedCount)
	}
	// 执行入口原子消费 → 1/2
	o.approver.ConsumeRTCardForExecution(p.ID, action, "s6", "run_command")
	got2b, _ := st.GetRedTeamTask(p.ID, card.ID)
	if got2b.ConsumedCount != 1 {
		t.Fatalf("B1 执行入口消费后配额应为 1/2，实得 %d/2", got2b.ConsumedCount)
	}
	// 消费两次后配额耗尽 → 第三次动作拒绝
	_, _ = o.approver.Request(context.Background(), p.ID, "s6", action, "L2")
	o.approver.ConsumeRTCardForExecution(p.ID, action, "s6", "run_command")
	got3, _ := st.GetRedTeamTask(p.ID, card.ID)
	if got3.ConsumedCount < 2 {
		t.Fatalf("第二次动作应继续扣减，实得 %d", got3.ConsumedCount)
	}
	decision3, err3 := o.approver.Request(context.Background(), p.ID, "s6", action, "L2")
	if err3 == nil && decision3 != "" {
		t.Fatalf("配额耗尽后动作应拒绝: decision=%s", decision3)
	}
}

func TestB2ApprovalConsumedOnApprove(t *testing.T) {
	o, st, p := v920Orch(t, "production_safe")
	p.AutoApprove = "all"
	_ = st.SaveProject(p)
	// 并发 8 goroutine 各自 Request（每次新工单）——批准即消费：ExecutionCount=1
	var wg sync.WaitGroup
	cnt := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := o.approver.Request(context.Background(), p.ID, "s5", "写探针 CANARY-consume", "L1")
			if err == nil {
				cnt <- 1
			} else {
				cnt <- 0
			}
		}()
	}
	wg.Wait()
	close(cnt)
	ok := 0
	for c := range cnt {
		ok += c
	}
	if ok != 8 {
		t.Fatalf("每次 Request 新工单应全部放行，实得 %d/8", ok)
	}
	// 单张工单重复消费 → CONSUMED/QUOTA 拒绝（单次语义真实化）
	aps, _ := st.ListApprovals(p.ID)
	var approved *store.Approval
	for _, x := range aps {
		if x.Status == "approved" && strings.Contains(x.Action, "CANARY-consume") {
			approved = x
			break
		}
	}
	if approved == nil {
		t.Fatal("应有已批准工单")
	}
	if errTxt := o.approver.ConsumeApproval(approved.ID); errTxt == "" ||
		(!strings.Contains(errTxt, "CONSUMED") && !strings.Contains(errTxt, "QUOTA")) {
		t.Fatalf("B2 批准即消费后重复消费应拒绝: %s", errTxt)
	}
}

func TestB3GateDenyAuditEvent(t *testing.T) {
	o, st, p := v940EngOrch(t)
	repo := NewDomainRepository(st)
	g := &TaskGateway{o: o, ProjectID: p.ID}
	// 范围外动作 → governanceGates 拦截（DENY_BY_GATE 路径）
	g.Authorize("T-B3", "s4", "curl -s https://out-of-scope.example.net/admin")
	events, _ := repo.ListAuditEvents(p.ID)
	found := false
	for _, e := range events {
		if strings.Contains(e.Action, "out-of-scope") && e.Decision == "DENY" && strings.Contains(e.ReasonCode, "DENY_BY_GATE") {
			found = true
		}
	}
	if !found {
		t.Fatalf("B3 DENY_BY_GATE 路径必须写 AuditEvent（决策全路径贯通）: %d 条", len(events))
	}
}
