package engine

// v10.0.2 P0-01（修复指令 §三 P0-01）：统一 ActionRequest、PEP、审批和 Permit 回归测试。
//   T01 全长 SHA-256 摘要：任意关键字段篡改拒绝 + 摘要确定性。
//   T02 空/不存在 ApprovalID 禁止签发 Permit。
//   T03 审批与 Permit 绑定：只能消费对应审批签发的 Permit；审批撤销/摘要篡改后消费拒绝。
//   T06 Scope/ROE 版本变化后旧 Permit 拒绝消费。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v1002PermitOrch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.approver = NewApprover(st, o.bus, "all")
	p := &store.Project{ID: "P-PMT02", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

func baseReq() ActionRequest {
	return ActionRequest{ProjectID: "P-PMT02", Stage: "s4", TaskID: "T-1", ActionID: "A-1",
		Tool: "run_command", Target: "https://t.example.com", Endpoint: "/api/x",
		IdentityID: "ID-1", Command: "curl -s https://t.example.com/api/x", Risk: "L1",
		ScopeROEVersion: "v1", Profile: "production_safe"}
}

// TestT01_FullDigestAndDeterminism T01：64 位全长 SHA-256 + 确定性（同输入同摘要）。
func TestT01_FullDigestAndDeterminism(t *testing.T) {
	req := baseReq()
	d := req.Digest()
	if len(d) != 64 {
		t.Fatalf("T01 摘要必须为完整 SHA-256（64 hex），实得 %d 位: %s", len(d), d)
	}
	if d != req.Digest() {
		t.Fatal("T01 摘要必须确定性（同一规范化输入两次计算一致）")
	}
	// 字段篡改 → 摘要变化（ScopeROEVersion/Profile 为服务端权威字段，篡改维度由 T06 真实变更覆盖）
	tam := req
	tam.Target = "https://evil.example.net"
	if tam.Digest() == d {
		t.Fatal("T01 目标篡改必须产生不同摘要")
	}
}

// TestT02_IssuePermitRequiresApproval T02：空/不存在 ApprovalID 禁止签发 Permit。
func TestT02_IssuePermitRequiresApproval(t *testing.T) {
	o, _, p := v1002PermitOrch(t)
	req := baseReq()
	// 空 ApprovalID
	if _, err := o.approver.IssuePermitFor(&req, ""); err == nil || !strings.Contains(err.Error(), "APPROVAL") {
		t.Fatalf("T02 空 ApprovalID 必须拒绝签发，实得 err=%v", err)
	}
	// 不存在的 ApprovalID
	if _, err := o.approver.IssuePermitFor(&req, "AP-NOT-EXIST"); err == nil ||
		!strings.Contains(err.Error(), "APPROVAL") {
		t.Fatalf("T02 不存在 ApprovalID 必须拒绝签发，实得 err=%v", err)
	}
	_ = p
}

// TestT03_ApprovalPermitBinding T03：审批绑定全链——签发校验审批状态/摘要/项目/阶段；
// 消费校验审批仍有效且摘要一致；审批撤销后消费拒绝。
func TestT03_ApprovalPermitBinding(t *testing.T) {
	o, st, _ := v1002PermitOrch(t)
	req := baseReq()
	decision, permitID, err := o.approver.RequestAction(context.Background(), &req)
	if err != nil || (decision != "approved" && decision != "auto-approved") || permitID == "" {
		t.Fatalf("T03 正向签发应成功: %v %s %s", err, decision, permitID)
	}
	pr, _ := st.GetPermit(permitID)
	if pr.ApprovalID == "" {
		t.Fatal("T03 Permit 必须绑定非空 ApprovalID（禁止空绑定签发）")
	}
	ap, gerr := st.GetApproval(pr.ApprovalID)
	if gerr != nil || ap == nil {
		t.Fatalf("T03 绑定的审批记录必须存在: %v", gerr)
	}
	if ap.Status != "approved" {
		t.Fatalf("T03 绑定审批应为 approved，实得 %s", ap.Status)
	}
	// v10.0.2（P0-01）：审批摘要必须等于 Permit 摘要（服务端权威口径）且为 64 位全长
	if ap.ActionDigest != pr.ActionDigest || len(ap.ActionDigest) != 64 {
		t.Fatalf("T03 审批摘要必须与 Permit 摘要一致且为完整 SHA-256: len=%d", len(ap.ActionDigest))
	}
	// 消费前审批摘要篡改 → 拒绝
	ap.ActionDigest = strings.Repeat("f", 64)
	_ = st.SaveApproval(ap)
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, req.Digest()); errTxt == "" ||
		!strings.Contains(errTxt, "APPROVAL") {
		t.Fatalf("T03 审批摘要篡改后消费必须拒绝，实得 %q", errTxt)
	}
	// 恢复审批 → 消费成功
	ap.ActionDigest = req.Digest()
	_ = st.SaveApproval(ap)
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, req.Digest()); errTxt != "" {
		t.Fatalf("T03 恢复后消费应成功: %s", errTxt)
	}
	// 审批撤销（status 置 rejected）→ 新 Permit 消费拒绝（按 Permit 绑定精确定位工单）
	_, permitID2, _ := o.approver.RequestAction(context.Background(), &req)
	pr2, gerr2 := st.GetPermit(permitID2)
	if gerr2 != nil || pr2.ApprovalID == "" {
		t.Fatalf("T03 第二张 Permit 应绑定工单: %v", gerr2)
	}
	ap2, _ := st.GetApproval(pr2.ApprovalID)
	if ap2 != nil {
		ap2.Status = "rejected"
		_ = st.SaveApproval(ap2)
	}
	if errTxt := o.approver.ValidateAndConsumePermit(permitID2, req.Digest()); errTxt == "" ||
		!strings.Contains(errTxt, "APPROVAL") {
		t.Fatalf("T03 审批撤销后消费必须拒绝，实得 %q", errTxt)
	}
}

// TestT06_ScopeROEVersionChange T06：Scope/ROE 版本变化后旧 Permit 不得消费。
func TestT06_ScopeROEVersionChange(t *testing.T) {
	o, st, p := v1002PermitOrch(t)
	req := baseReq()
	_, permitID, err := o.approver.RequestAction(context.Background(), &req)
	if err != nil || permitID == "" {
		t.Fatalf("T06 签发应成功: %v", err)
	}
	// 授权版本变化（ROE 确认时点推进）
	p.ROEAcknowledgedAt = "2026-12-04T00:00:00Z"
	_ = st.SaveProject(p)
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, req.Digest()); errTxt == "" ||
		!strings.Contains(errTxt, "AUTH") {
		t.Fatalf("T06 授权版本变化后旧 Permit 必须拒绝，实得 %q", errTxt)
	}
}
