package engine

// v10.0.1 P1-02（方案 §2.5 R05）红队任务卡严格治理回归测试：
//   W-A AllowedActions 白名单必须按 ActionType 枚举精确匹配——子串命中不通过
//       （原 strings.Contains 子串匹配：动作文本偶然包含白名单词即放行）。
//   W-B 时间窗非法格式建卡必须失败（不静默降级为无时间限制）。
//   W-C 配额在实际执行开始时原子消费——审批批准不再扣减（执行失败/未执行零消耗）。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func v1002RTOrch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-RT10", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused", ExecutionProfile: "redteam"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestWA_AllowedActionsEnumExact W-A：白名单 [run_command] 时 ToolName=http_request 拒绝；
// 同名字出现在文本中但通道不符也拒绝（原子串匹配误放行路径）。
func TestWA_AllowedActionsEnumExact(t *testing.T) {
	_, st, p := v1002RTOrch(t)
	if _, err := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: p.ID, Stage: "s6",
		Category: "lateral", Target: "10.0.0.0/24", Status: "active",
		AllowedActions: []string{"run_command"}, MaxExecutionCount: 3}); err != nil {
		t.Fatal(err)
	}
	// 通道不符：http_request 通道（动作文本含 run_command 字样也不放行）
	_, msg := matchRedTeamAuth(st, p.ID, RTActionRequest{
		Category: "lateral", Targets: []string{"10.0.0.5"},
		ImpactLevel: "probe", ActionText: "curl http://10.0.0.5 run_command", ToolName: "http_request"})
	if msg == "" || !strings.Contains(msg, "RT_ACTION_MISMATCH") {
		t.Fatalf("W-A 白名单通道不符应 RT_ACTION_MISMATCH，实得 %s", msg)
	}
	// 通道精确匹配：run_command 通道放行
	card, msg2 := matchRedTeamAuth(st, p.ID, RTActionRequest{
		Category: "lateral", Targets: []string{"10.0.0.5"},
		ImpactLevel: "probe", ActionText: "nmap -sV 10.0.0.5", ToolName: "run_command"})
	if msg2 != "" || card == nil {
		t.Fatalf("W-A run_command 通道应放行: %s", msg2)
	}
}

// TestWB_StrictTimeWindow W-B：非法时间窗建卡失败（不静默为无限制）。
func TestWB_StrictTimeWindow(t *testing.T) {
	o, _, p := v1002RTOrch(t)
	o.heads = v888Heads(t)
	res := o.toolRecordRTCard(p, "s6", map[string]any{
		"category": "lateral", "target": "10.0.0.0/24", "reason": "W-B 非法时间窗",
		"time_window": "25:99-30:00",
	})
	if !strings.Contains(res, "时间窗") || !strings.Contains(res, "错误") {
		t.Fatalf("W-B 非法时间窗建卡应失败: %s", truncateText(res, 160))
	}
	// 合法时间窗建卡成功且解析生效
	res2 := o.toolRecordRTCard(p, "s6", map[string]any{
		"category": "lateral", "target": "10.0.0.0/24", "reason": "W-B 合法时间窗",
		"time_window": "09:00-18:00",
	})
	if strings.HasPrefix(res2, "错误") {
		t.Fatalf("W-B 合法时间窗建卡应成功: %s", truncateText(res2, 160))
	}
}

// TestWC_QuotaConsumedAtExecution W-C：审批批准不扣配额；实际执行入口扣减。
func TestWC_QuotaConsumedAtExecution(t *testing.T) {
	o, st, p := v1002RTOrch(t)
	o.heads = v888Heads(t)
	exp := time.Now().Add(2 * time.Hour)
	cardID, _ := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: p.ID, Stage: "s6",
		Category: "lateral", Target: "127.0.0.1", Status: "active",
		MaxImpactLevel: "probe", MaxExecutionCount: 2, ExpiresAt: &exp})
	o.approver = NewApprover(st, o.bus, "all")
	// 被拒动作（目标不在卡授权范围）→ 审批拒绝，零消耗（P1-02 时序）
	resRej := o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"touch /tmp/rt-lateral-test-10.9.9.9","reason":"W-C 目标不符应拒"}`))
	if !strings.Contains(resRej, "拒绝") && !strings.Contains(resRej, "RT_") {
		t.Fatalf("W-C 目标不符动作应被卡门拒绝: %s", truncateText(resRej, 160))
	}
	t0, _ := st.GetRedTeamTask(p.ID, cardID)
	if t0.ConsumedCount != 0 {
		t.Fatalf("W-C 审批拒绝必须零消耗，实得 %d", t0.ConsumedCount)
	}
	// 真实执行（目标/影响均匹配卡）→ 执行入口原子消费 1 次
	o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"echo lateral 探测 127.0.0.1","reason":"W-C 执行消费"}`))
	t1, _ := st.GetRedTeamTask(p.ID, cardID)
	if t1.ConsumedCount != 1 {
		t.Fatalf("W-C 执行入口应原子消费 1 次，实得 %d", t1.ConsumedCount)
	}
	// 再次真实执行 → 累计 2
	o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"echo lateral 探测 127.0.0.1 二次","reason":"W-C 执行消费二"}`))
	t2, _ := st.GetRedTeamTask(p.ID, cardID)
	if t2.ConsumedCount != 2 {
		t.Fatalf("W-C 二次执行应累计消费 2 次，实得 %d", t2.ConsumedCount)
	}
}
