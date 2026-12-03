package engine

// v9.7.1 交叉核对回归测试（方案 V1.1 §4.7「多张卡存在时能够正确选择符合条件的卡，
// 不能因第一张不匹配就直接误拒」+ §3.6 run_async 迁移）：
//   M1 多卡选择：卡 A（目标 X）在前、卡 B（目标 Y）在后——对 Y 的动作应选中 B 放行，
//      不得因 A 目标不匹配而误拒。
//   M2 run_async 执行前 Permit 原子消费（与 run_command 同级，§3.6 逐项迁移）。

import (
	"context"
	"strings"
	"testing"

)

// TestM1MultiCardSelectsMatching M1：两张同类卡不同目标 → 按目标选中正确卡。
func TestM1MultiCardSelectsMatching(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	// 卡 A：目标 10.0.0.0/24（先建，active）
	gotA := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","reason":"网段 A 授权"}`))
	if strings.Contains(gotA, "错误") {
		t.Fatal("卡 A 建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	cardA := tasks[0]
	cardA.Status = "active"
	_ = st.UpsertRedTeamTask(cardA)
	// 卡 B：目标 192.168.1.0/24（后建，active）
	gotB := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"192.168.1.0/24","reason":"网段 B 授权"}`))
	if strings.Contains(gotB, "错误") {
		t.Fatal("卡 B 建卡应成功")
	}
	tasks2, _ := st.ListRedTeamTasks(p.ID)
	cardB := tasks2[1]
	cardB.Status = "active"
	_ = st.UpsertRedTeamTask(cardB)

	// 对 192.168.1.50 的动作 → 应选中卡 B 放行（第一张 A 目标不匹配不得误拒）
	card, errTxt := matchRedTeamAuth(st, p.ID, RTActionRequest{
		Category: "lateral", Targets: []string{"192.168.1.50"}, ImpactLevel: "probe"})
	if errTxt != "" || card == nil || card.ID != cardB.ID {
		t.Fatalf("M1 多卡应按目标选中 B：card=%v err=%s", card, errTxt)
	}
	// 对 10.0.0.31 的动作 → 选中卡 A
	cardA2, errTxt2 := matchRedTeamAuth(st, p.ID, RTActionRequest{
		Category: "lateral", Targets: []string{"10.0.0.31"}, ImpactLevel: "probe"})
	if errTxt2 != "" || cardA2 == nil || cardA2.ID != cardA.ID {
		t.Fatalf("M1 对 A 网段应选中卡 A: %v %s", cardA2, errTxt2)
	}
	// 对两网段之外的目标 → 明确拒绝
	_, errTxt3 := matchRedTeamAuth(st, p.ID, RTActionRequest{
		Category: "lateral", Targets: []string{"172.16.0.9"}, ImpactLevel: "probe"})
	if errTxt3 == "" {
		t.Fatal("网段外目标应拒绝")
	}
}

// TestM2RunAsyncPermit M2：run_async 执行前 Permit 原子消费（生产接线补齐）。
func TestM2RunAsyncPermit(t *testing.T) {
	o, st, p := v970Orch(t)
	o.heads = v888Heads(t)
	res := o.dispatch(context.Background(), p, "s4", mkCall("run_async",
		`{"command":"echo async-permit-ok","reason":"M2 正向","timeout":30}`))
	if !strings.Contains(res, "async-permit-ok") && !strings.Contains(res, "job-") {
		t.Fatalf("M2 run_async 应放行: %s", truncateText(res, 200))
	}
	evs, _ := st.ListEvidence("P-V970")
	consumed := false
	for _, e := range evs {
		if e.ApprovedBy == "permit-gate" {
			consumed = true
		}
	}
	if !consumed {
		t.Fatal("M2 run_async Permit 消费必须留审计")
	}
}
