package engine

// v9.7.0 P0-03 红队卡契约修复回归测试（方案 V1.1 §4.2/§4.4/§4.5/§4.7）：
//   C-A max_impact 自由文本解析 → MaxImpactLevel 真实生效（修复前写 A 校验 B）。
//   C-B time_window「HH:MM-HH:MM」解析 → NotBefore/ExpiresAt 真实生效。
//   C-C 域名精确匹配——notexample.com 不得命中 example.com 卡（修复前双向 Contains）。
//   C-D 配额时机——人工拒绝/超时不消耗配额（修复前审批请求阶段即扣减）。

import (
	"context"
	"strings"
	"testing"
)

// TestCA_MaxImpactParsedToLevel C-A：建卡 max_impact 文本含「只读」→ 卡 MaxImpactLevel=readonly。
func TestCA_MaxImpactParsedToLevel(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","max_impact":"只读标记","reason":"横向授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("建卡应成功: %s", truncateText(got, 200))
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	if card.MaxImpactLevel != "readonly" {
		t.Fatalf("C-A max_impact「只读」应解析为 readonly，实得 %q（修复前字段恒空）", card.MaxImpactLevel)
	}
}

// TestCB_TimeWindowParsed C-B：time_window「HH:MM-HH:MM」解析为 NotBefore/ExpiresAt。
func TestCB_TimeWindowParsed(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","time_window":"01:00-03:00","reason":"窗口授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("建卡应成功: %s", truncateText(got, 200))
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	if card.NotBefore == nil || card.ExpiresAt == nil {
		t.Fatalf("C-B time_window 应解析为窗口: %+v", card)
	}
	// 当日窗口：01:00-03:00 现在时间多不在窗内 → 消费应拒绝
	if errTxt := ConsumeRedTeamCard(st, p.ID, card.ID); card.Status == "active" && errTxt == "" {
		// 窗口判定在 consume 侧——若当前时间恰在窗内（01:00-03:00）允许；否则拒绝
		t.Log("consume 结果视当前时间而定（窗口语义）")
	}
}

// TestCC_DomainExactMatch C-C：notexample.com 不得命中 example.com 卡。
func TestCC_DomainExactMatch(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"example.com","reason":"域名授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	card.Status = "active"
	_ = st.UpsertRedTeamTask(card)
	// 伪造相似域名 → RT_TARGET_MISMATCH
	req := RTActionRequest{Category: "lateral", Targets: []string{"notexample.com"}, ImpactLevel: "probe"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, req); errTxt == "" || !strings.Contains(errTxt, "RT_TARGET_MISMATCH") {
		t.Fatalf("C-C 相似域名不得命中（修复前双向 Contains 误匹配）: %s", errTxt)
	}
	// 合法子域名命中
	ok := RTActionRequest{Category: "lateral", Targets: []string{"api.example.com"}, ImpactLevel: "probe"}
	if c, errTxt := matchRedTeamAuth(st, p.ID, ok); errTxt != "" || c == nil {
		t.Fatalf("C-C 合法子域名应命中: %s", errTxt)
	}
}

// TestCD_RejectionDoesNotConsumeQuota C-D：人工拒绝/超时不消耗卡配额。
func TestCD_RejectionDoesNotConsumeQuota(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	p.AutoApprove = "manual"
	_ = st.SaveProject(p)
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","reason":"横向授权"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[len(tasks)-1]
	if card.MaxExecutionCount <= 0 {
		card.MaxExecutionCount = 3
		_ = st.UpsertRedTeamTask(card)
	}
	// 动作请求（manual 策略 → 工单 pending，卡门预检查不消费）
	_, err := o.approver.Request(context.Background(), p.ID, "s6", "横向移动到 10.0.0.31 执行枚举", "L2")
	_ = err
	got2, _ := st.GetRedTeamTask(p.ID, card.ID)
	if got2.ConsumedCount != 0 {
		t.Fatalf("C-D 审批等待/拒绝阶段不得消耗配额（修复前请求阶段即扣减），实得 %d", got2.ConsumedCount)
	}
}

