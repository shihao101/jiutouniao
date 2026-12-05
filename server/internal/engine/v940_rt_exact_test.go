package engine

// v9.4.0 P0-03 红队任务卡精确授权回归测试（方案《v9.3.1 优化修复方案 V1.0》§5.3/§5.5）：
// Scope 证明「项目是否允许碰目标」；RedTeamTask 证明「这张专项授权是否允许对该目标执行
// 这类具体动作」——两层必须同时通过。不允许仅按类别匹配 active 卡，不允许一张卡对同类
// 别所有目标无限通用。匹配维度：目标集合 / action_digest / 时间窗 not_before-expires_at /
// 最大影响级别 / 执行次数原子扣减 / 停止条件与重放拒绝。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// rtCardHelper 建卡并人工批准（返回卡 ID）。
func rtCardHelper(t *testing.T, o *Orchestrator, p *store.Project, mutate func(*store.RedTeamTask)) string {
	t.Helper()
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","max_impact":"只读枚举","reason":"横向授权任务"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("建卡应成功: %s", truncateText(got, 240))
	}
	tasks, _ := o.store.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	// v10.0.1（P1-02）：LLM 申报摘要不再入卡——摘要绑定由后端 ActionRequest 计算；
	// 本组测试锁定"卡绑定摘要≠请求摘要即拒"的执行校验，摘要为测试预置值。
	card.ActionDigest = "lat-digest-1"
	card.MaxExecutionCount = 2 // 默认两次动作余量（集成场景多次 Request）
	if mutate != nil {
		mutate(card)
	}
	_ = o.store.UpsertRedTeamTask(card)
	if err := o.approver.Decide(card.ApprovalID, true, "tester"); err != nil {
		t.Fatal(err)
	}
	final, _ := o.store.GetRedTeamTask(p.ID, card.ID)
	return final.ID
}

// TestRT01TargetMismatch RT-01：卡授权目标 A，动作目标 B（B 也在 Scope 内）→ 拒绝。
func TestRT01TargetMismatch(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	rtCardHelper(t, o, p, nil)
	req := RTActionRequest{Category: "lateral", Targets: []string{"192.168.1.50"}, ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_TARGET_MISMATCH") {
		t.Fatalf("RT-01 目标不匹配应拒绝: %s", errTxt)
	}
	_ = st
}

// TestRT02ActionDigestMismatch RT-02：卡绑定动作 X（digest），实际动作 Y → 拒绝。
func TestRT02ActionDigestMismatch(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	rtCardHelper(t, o, p, nil)
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "other-digest", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_ACTION_MISMATCH") {
		t.Fatalf("RT-02 动作摘要不匹配应拒绝: %s", errTxt)
	}
}

// TestRT03DigestChangeRequiresReapproval RT-03：ActionDigest/参数变化 → 拒绝并要求重新审批。
func TestRT03DigestChangeRequiresReapproval(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	rtCardHelper(t, o, p, nil)
	// 原摘要动作放行
	ok := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, ok); errTxt != "" {
		t.Fatalf("原摘要应放行: %s", errTxt)
	}
	// 摘要变化 → RT_ACTION_MISMATCH（要求重新建卡）
	chg := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-CHANGED", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, chg); errTxt == "" || !strings.Contains(errTxt, "RT_ACTION_MISMATCH") {
		t.Fatalf("RT-03 摘要变化应拒绝: %s", errTxt)
	}
}

// TestRT04OutsideWindow RT-04：动作在时间窗外（not_before 未到 / expires_at 已过）→ 拒绝。
func TestRT04OutsideWindow(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// not_before 在未来
	future := time.Now().Add(2 * time.Hour)
	rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.NotBefore = &future })
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_OUTSIDE_WINDOW") {
		t.Fatalf("RT-04 未到时间窗应拒绝: %s", errTxt)
	}
	// expires_at 已过
	past := time.Now().Add(-time.Hour)
	tasks, _ := st.ListRedTeamTasks(p.ID)
	tasks[0].NotBefore = nil
	tasks[0].ExpiresAt = &past
	_ = st.UpsertRedTeamTask(tasks[0])
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_OUTSIDE_WINDOW") {
		t.Fatalf("RT-04 已过时间窗应拒绝: %s", errTxt)
	}
}

// TestRT05ImpactExceeded RT-05：请求影响级别高于卡 MaxImpactLevel → 拒绝。
func TestRT05ImpactExceeded(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.MaxImpactLevel = "probe" })
	// exec 级动作 > probe 卡
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "exec"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_IMPACT_EXCEEDED") {
		t.Fatalf("RT-05 超影响上限应拒绝: %s", errTxt)
	}
	// probe 级动作 ≤ probe 卡 → 放行
	ok := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, ok); errTxt != "" {
		t.Fatalf("同级影响应放行: %s", errTxt)
	}
}

// TestRT06QuotaExceeded RT-06：执行次数配额原子扣减，超限拒绝（并发安全）。
func TestRT06QuotaExceeded(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	cardID := rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.MaxExecutionCount = 2; c.ConsumedCount = 0 })
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	// 消费两次成功
	for i := 0; i < 2; i++ {
		if errTxt := ConsumeRedTeamCard(st, p.ID, cardID); errTxt != "" {
			t.Fatalf("第 %d 次消费应成功: %s", i+1, errTxt)
		}
	}
	// 第三次：配额耗尽（含并发语义——事务内 CAS）
	if errTxt := ConsumeRedTeamCard(st, p.ID, cardID); errTxt == "" || !strings.Contains(errTxt, "RT_QUOTA_EXCEEDED") {
		t.Fatalf("RT-06 配额耗尽应拒绝: %s", errTxt)
	}
	// 配额耗尽后匹配拒绝
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_QUOTA_EXCEEDED") {
		t.Fatalf("配额耗尽后匹配应拒绝: %s", errTxt)
	}
	// 并发压力：8 goroutine 抢 1 配额，最多 1 个成功
	cardID2 := rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.MaxExecutionCount = 1; c.ConsumedCount = 0 })
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		go func() { results <- len(ConsumeRedTeamCard(st, p.ID, cardID2)) }()
	}
	success := 0
	for i := 0; i < 8; i++ {
		if <-results == 0 {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("RT-06 并发抢配额应恰好 1 个成功，实得 %d", success)
	}
}

// TestRT07StopConditionStopsCard RT-07：停止条件触发（卡消费/撤销）后关联动作停止放行。
func TestRT07StopConditionStopsCard(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	cardID := rtCardHelper(t, o, p, nil)
	// 停止：卡撤销 → 关联类动作全部拒绝（停止传播语义）
	got := o.dispatch(context.Background(), p, "s6", mkCall("update_rt_card",
		`{"id":"`+cardID+`","state":"cancelled","reason":"停止条件触发：发现业务数据"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("撤销应成功: %s", truncateText(got, 200))
	}
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" {
		t.Fatal("RT-07 卡撤销后关联动作不得放行")
	}
}

// TestRT08ReplayRejected RT-08：卡消费/取消后重放拒绝。
func TestRT08ReplayRejected(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	cardID := rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.MaxExecutionCount = 1 })
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if errTxt := ConsumeRedTeamCard(st, p.ID, cardID); errTxt != "" {
		t.Fatal("首次消费应成功")
	}
	// 配额耗尽（1/1）与状态 consumed 均为消费后重放拒绝形态（方案 RT-08）
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" ||
		(!strings.Contains(errTxt, "RT_CONSUMED") && !strings.Contains(errTxt, "RT_QUOTA_EXCEEDED")) {
		t.Fatalf("RT-08 消费后重放应拒绝: %s", errTxt)
	}
}

// TestRT09MalformedCardFailClosed RT-09：卡字段缺失/非法 → fail-closed 拒绝。
func TestRT09MalformedCardFailClosed(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// 非法类别卡（绕过工具直接写库模拟脏数据）
	rtCardHelper(t, o, p, func(c *store.RedTeamTask) { c.Category = "unknown-cat" })
	req := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ActionDigest: "lat-digest-1", ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" {
		t.Fatal("RT-09 脏数据卡存在时同类匹配不得静默放行（fail-closed）")
	}
	// 未知影响级别 → fail-closed 视为 exec（最高）
	if lvl := impactLevelOrExec(""); lvl != "exec" {
		t.Fatalf("未知影响级别应 fail-closed 为 exec，实得 %s", lvl)
	}
}

// TestRTGateIntegrationWithApprover 治理门集成：红队档 L2 动作经精确匹配（目标不匹配拒绝）。
func TestRTGateIntegrationWithApprover(t *testing.T) {
	o, _, p := v920Orch(t, "redteam")
	rtCardHelper(t, o, p, nil)
	// 动作文本目标在卡目标网段外 → 拒绝（经 Request 全链）
	decision, err := o.approver.Request(context.Background(), p.ID, "s6", "横向移动到 192.168.1.50 执行枚举", "L2")
	if err == nil && decision != "" {
		t.Fatalf("目标在卡外不得放行: decision=%s err=%v", decision, err)
	}
	// 动作目标在卡网段内 + 原摘要 → 放行
	decision, err = o.approver.Request(context.Background(), p.ID, "s6", "横向移动到 10.0.0.31 执行枚举 摘要 lat-digest-1", "L2")
	if err != nil || decision == "" {
		t.Fatalf("卡内目标原摘要应放行: decision=%s err=%v", decision, err)
	}
}
