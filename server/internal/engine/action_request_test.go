package engine

// v10.0.1 P1-01（方案 §2.1 R01 问题 A/P1-01）ActionRequest 完整摘要绑定回归测试：
// Permit 摘要绑定完整规范化动作上下文——目标/工具/参数/身份/授权版本任一篡改
// → 原子消费拒绝（DIGEST_MISMATCH）。

import (
	"context"
	"strings"
	"testing"
)

// TestV1001_ActionRequestDigestTamper 各字段篡改逐一拒绝。
func TestV1001_ActionRequestDigestTamper(t *testing.T) {
	o, st, p := v970Orch(t)
	base := ActionRequest{ProjectID: p.ID, Stage: "s4", TaskID: "T-1", ActionID: "A-1",
		Tool: "run_command", Target: "https://t.example.com", Endpoint: "/api/x",
		IdentityID: "ID-1", Command: "curl -s https://t.example.com/api/x", Risk: "L1",
		ScopeROEVersion: "v1", Profile: "production_safe"}
	// v10.0.2（P0-01）：指针传递——服务端就地填充权威字段（ScopeROEVersion/Profile）
	decision, permitID, err := o.approver.RequestAction(context.Background(), &base)
	if err != nil || (decision != "approved" && decision != "auto-approved") || permitID == "" {
		t.Fatalf("正向签发应成功: %v %s %s", err, decision, permitID)
	}
	pr, gerr := o.store.GetPermit(permitID)
	if gerr != nil || pr.ActionDigest != base.Digest() {
		t.Fatalf("Permit 应绑定完整摘要: %+v err=%v", pr, gerr)
	}
	// 正确摘要消费成功
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, base.Digest()); errTxt != "" {
		t.Fatalf("正确摘要应消费成功: %s", errTxt)
	}
	// 各字段篡改 → 全部拒绝（重放+篡改双拒，取首个篡改原因）
	// v10.0.2（P0-01）：ScopeROEVersion/Profile 为服务端权威填充（客户端声明被覆盖），
	// 其篡改维度由 TestT06_ScopeROEVersionChange 以真实授权版本变化覆盖。
	cases := map[string]ActionRequest{
		"Target":   {Target: "https://evil.example.net"},
		"Endpoint": {Endpoint: "/api/y"},
		"Tool":     {Tool: "http_request"},
		"Command":  {Command: "curl -s https://t.example.com/api/x -o /tmp/x"},
		"Identity": {IdentityID: "ID-2"},
		"TaskID":   {TaskID: "T-2"},
	}
	for name, tam := range cases {
		// 每个篡改用新签发的 Permit（隔离篡改维度）
		_, pid2, _ := o.approver.RequestAction(context.Background(), &base)
		if pid2 == "" {
			t.Fatalf("%s 篡改用例签发失败", name)
		}
		tampered := base
		switch name {
		case "Target":
			tampered.Target = tam.Target
		case "Endpoint":
			tampered.Endpoint = tam.Endpoint
		case "Tool":
			tampered.Tool = tam.Tool
		case "Command":
			tampered.Command = tam.Command
		case "Identity":
			tampered.IdentityID = tam.IdentityID
		case "TaskID":
			tampered.TaskID = tam.TaskID
		}
		if errTxt := o.approver.ValidateAndConsumePermit(pid2, tampered.Digest()); errTxt == "" ||
			!strings.Contains(errTxt, "DIGEST_MISMATCH") {
			t.Fatalf("%s 篡改应 DIGEST_MISMATCH，实得 %q", name, errTxt)
		}
		_ = st // store 断言已在正向链完成
	}
}
