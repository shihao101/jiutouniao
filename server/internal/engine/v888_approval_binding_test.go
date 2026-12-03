package engine

// v8.8.0 P0-03 审批动作绑定回归测试（方案《九头鸟智能体深度优化改造方案》§4.2/§14.1）：
// 审批不能只绑定「允许执行 S6」或「允许红队模式」——每张工单必须绑定具体动作与参数摘要、
// 授权版本与有效期；参数变化或审批过期时必须重新审批（§12.3 负向测试⑥⑦）。
//   - 工单创建即记录 ActionDigest（stage|action|risk 参数摘要）与 AuthVersion（范围+ROE+执行档 授权版本）；
//     不同参数 → 不同摘要 → 新工单（变参必重新审批）。
//   - 授权版本变化（范围扩展/ROE 确认/执行档切换）→ 该项目全部待批工单确定性失效
//     （旧授权语境下签发的审批不得在新语境下消费）。
//   - 审批过期：工单超过有效期后人工批准被拒绝（状态置 expired，留审计）。

import (
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// v888WithApprover v48Orchestrator 的审批矩阵装配（harness 默认不带 approver）。
func v888WithApprover(t *testing.T) (*Orchestrator, *store.Store) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.approver = NewApprover(st, o.bus, "manual")
	return o, st
}

// TestV888ApprovalBindsActionDigestAndAuthVersion P0-03：工单必须携带参数摘要与授权版本；
// 参数变化 → 摘要变化（即必须重新走审批，不得复用旧批）。
func TestV888ApprovalBindsActionDigestAndAuthVersion(t *testing.T) {
	o, st := v888WithApprover(t)
	p := &store.Project{ID: "P-V888-AP1", Target: "https://t.example.com", Authorized: true,
		AutoApprove: "all", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if _, err := o.approver.Request(nil, "P-V888-AP1", "s5", "写探针 /api/payload CANARY-a1", "L1"); err != nil {
		t.Fatalf("all 策略下 L1 应自动批准: %v", err)
	}
	aps, _ := st.ListApprovals("P-V888-AP1")
	if len(aps) != 1 {
		t.Fatalf("应留 1 张工单，实得 %d", len(aps))
	}
	ap := aps[0]
	if ap.ActionDigest == "" {
		t.Fatal("工单必须记录参数摘要 ActionDigest（方案 §4.2 parameter_digest）")
	}
	if ap.AuthVersion == "" {
		t.Fatal("工单必须记录授权版本 AuthVersion（方案 §4.2 scope/roe_version）")
	}
	if ap.ExpiresAt == nil {
		t.Fatal("工单必须记录有效期 ExpiresAt（方案 §4.2 expires_at）")
	}
	// 参数变化 → 摘要必然变化（绑定具体动作而非动作类别）
	if _, err := o.approver.Request(nil, "P-V888-AP1", "s5", "写探针 /api/payload CANARY-b2", "L1"); err != nil {
		t.Fatal(err)
	}
	aps, _ = st.ListApprovals("P-V888-AP1")
	if len(aps) != 2 {
		t.Fatalf("变参后应产生第二张工单，实得 %d", len(aps))
	}
	if aps[0].ActionDigest == aps[1].ActionDigest {
		t.Fatal("不同参数的工单摘要不得相同——参数变化必须重新审批")
	}
}

// TestV888PendingApprovalInvalidatedOnAuthChange P0-03：授权版本变化（执行档切换为样本）
// 后，该项目全部待批工单确定性失效——旧语境审批不得在新语境消费（方案 §4.2）。
func TestV888PendingApprovalInvalidatedOnAuthChange(t *testing.T) {
	o, st := v888WithApprover(t)
	p := &store.Project{ID: "P-V888-AP2", Target: "https://t.example.com", Authorized: true,
		ExecutionProfile: "production_safe", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ap := &store.Approval{ProjectID: "P-V888-AP2", Stage: "s6", Action: "持久化验证（预批准档内）",
		Risk: "L2", Status: "pending", Mode: "manual", RequestedAt: now,
		ActionDigest: "d1", AuthVersion: "v1", ExpiresAt: &now}
	if _, err := st.AddApproval(ap); err != nil {
		t.Fatal(err)
	}
	if n := o.approver.InvalidatePendingOnAuthChange("P-V888-AP2", "execution-profile-change"); n != 1 {
		t.Fatalf("应失效 1 张待批工单，实得 %d", n)
	}
	got, err := st.GetApproval(ap.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "cancelled" {
		t.Fatalf("待批工单应置 cancelled，实得 %s", got.Status)
	}
	if !strings.Contains(got.DecidedBy, "execution-profile-change") {
		t.Fatalf("失效原因应留痕 DecidedBy，实得 %s", got.DecidedBy)
	}
}

// TestV888DecideRejectsExpiredApproval P0-03：过期工单人工批准被拒绝——审批过期必须
// 重新审批（方案 §12.3 负向测试⑥「审批已过期，尝试使用旧审批执行」）。
func TestV888DecideRejectsExpiredApproval(t *testing.T) {
	o, st := v888WithApprover(t)
	p := &store.Project{ID: "P-V888-AP3", Target: "https://t.example.com", Authorized: true, Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	ap := &store.Approval{ProjectID: "P-V888-AP3", Stage: "s5", Action: "写探针 CANARY-x",
		Risk: "L1", Status: "pending", Mode: "manual", RequestedAt: past,
		ActionDigest: "d2", AuthVersion: "v1", ExpiresAt: &past}
	if _, err := st.AddApproval(ap); err != nil {
		t.Fatal(err)
	}
	if err := o.approver.Decide(ap.ID, true, "tester"); err == nil {
		t.Fatal("过期工单的人工批准应被拒绝（审批过期必须重新审批）")
	}
	got, _ := st.GetApproval(ap.ID)
	if got.Status != "expired" {
		t.Fatalf("过期工单应置 expired，实得 %s", got.Status)
	}
}

// TestV888SetExecutionProfileInvalidatesPending P0-03 接线：执行档切换调用授权版本失效联动。
func TestV888SetExecutionProfileInvalidatesPending(t *testing.T) {
	o, st := v888WithApprover(t)
	p := &store.Project{ID: "P-V888-AP4", Target: "https://t.example.com", Authorized: true,
		ExecutionProfile: "production_safe", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ap := &store.Approval{ProjectID: "P-V888-AP4", Stage: "s5", Action: "写探针 CANARY-y",
		Risk: "L1", Status: "pending", Mode: "manual", RequestedAt: now,
		ActionDigest: "d3", AuthVersion: "v1", ExpiresAt: &now}
	if _, err := st.AddApproval(ap); err != nil {
		t.Fatal(err)
	}
	if err := o.SetExecutionProfile("P-V888-AP4", "redteam"); err != nil {
		t.Fatalf("执行档切换应成功: %v", err)
	}
	got, _ := st.GetApproval(ap.ID)
	if got.Status != "cancelled" {
		t.Fatalf("执行档切换后待批工单应失效 cancelled，实得 %s", got.Status)
	}
}
