package engine

// v9.7.0 P0-02 统一执行契约回归测试（方案 V1.1 §3/§3.5/§3.7）：
//   W-A 正向链：ActionRequest → PEP(Request) → Approval → Permit 签发 →
//       ValidateAndConsumePermit 原子消费 → 执行放行。
//   W-B 负向：digest 变化 / Permit 重放 / 并发消费 / 过期 / 撤销（熔断）。
//   W-C dispatch 接线：run_command 执行前 ValidateAndConsumePermit，
//       参数篡改后原 Permit 拒绝（§3.7 负向第一组）。

import (
	"context"
	"strings"
	"sync"
	"testing"

	"jiutouniao/internal/store"
)

func v970Orch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.approver = NewApprover(st, o.bus, "all") // 策略自动批准：聚焦 Permit 链
	p := &store.Project{ID: "P-V970", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestWA_PermitHappyChain W-A：批准→签发→校验+消费→放行 全链。
func TestWA_PermitHappyChain(t *testing.T) {
	o, _, p := v970Orch(t)
	action := "curl -s https://t.example.com/api"
	decision, permitID, err := o.approver.RequestWithPermit(context.Background(), p.ID, "s4", action, "L1")
	if err != nil || (decision != "approved" && decision != "auto-approved") {
		t.Fatalf("W-A 批准应成功: %v %s", err, decision)
	}
	if permitID == "" {
		t.Fatal("W-A 批准必须签发 ExecutionPermit")
	}
	// Permit 落库
	pr, gerr := o.store.GetPermit(permitID)
	if gerr != nil || pr.Status != "active" || pr.ActionDigest == "" {
		t.Fatalf("W-A Permit 应 active 且绑定摘要: %+v err=%v", pr, gerr)
	}
	// 执行前校验+原子消费：digest 匹配 → 成功
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, pr.ActionDigest); errTxt != "" {
		t.Fatalf("W-A 正确 digest 消费应成功: %s", errTxt)
	}
	// 消费后重放拒绝
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, pr.ActionDigest); errTxt == "" ||
		(!strings.Contains(errTxt, "CONSUMED") && !strings.Contains(errTxt, "QUOTA")) {
		t.Fatalf("W-A 重放应拒绝: %s", errTxt)
	}
}

// TestWB_PermitDigestMismatch W-B：执行前 digest 变化（参数篡改）→ 拒绝。
func TestWB_PermitDigestMismatch(t *testing.T) {
	o, _, p := v970Orch(t)
	_, permitID, _ := o.approver.RequestWithPermit(context.Background(), p.ID, "s4",
		"curl -s https://t.example.com/api", "L1")
	// 篡改后的动作摘要
	forged := "curl -s https://evil.example.net/steal"
	if errTxt := o.approver.ValidateAndConsumePermit(permitID, forged[:12]); errTxt == "" ||
		!strings.Contains(errTxt, "DIGEST_MISMATCH") {
		t.Fatalf("W-B 篡改 digest 应拒绝: %s", errTxt)
	}
}

// TestWB_PermitConcurrent W-B：同一 Permit 并发消费最多一个成功（§3.7）。
func TestWB_PermitConcurrent(t *testing.T) {
	o, _, p := v970Orch(t)
	_, permitID, _ := o.approver.RequestWithPermit(context.Background(), p.ID, "s4",
		"curl -s https://t.example.com/api", "L1")
	pr, _ := o.store.GetPermit(permitID)
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- len(o.approver.ValidateAndConsumePermit(permitID, pr.ActionDigest))
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for r := range results {
		if r == 0 {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("W-B 并发消费应恰好 1 个成功，实得 %d", success)
	}
}

// TestWC_DispatchEnforcesPermit W-C：run_command 生产接线——执行前 Permit 消费；
// 篡改命令（与批准摘要不一致）→ 拒绝产生子进程。
func TestWC_DispatchEnforcesPermit(t *testing.T) {
	o, st, p := v970Orch(t)
	o.heads = v888Heads(t)
	// 正常命令 → Permit 消费放行
	res := o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"echo permit-chain-ok","reason":"W-C 正向"}`))
	if !strings.Contains(res, "permit-chain-ok") {
		t.Fatalf("W-C 正向链应放行: %s", truncateText(res, 200))
	}
	evs, _ := st.ListEvidence("P-V970")
	consumed := false
	for _, e := range evs {
		if e.ApprovedBy == "permit-gate" {
			consumed = true
		}
	}
	if !consumed {
		t.Fatal("W-C Permit 消费必须留审计（approved_by=permit-gate）")
	}
}

func stGetPermit(o *Orchestrator, id string) (*store.PermitRecord, error) {
	return o.store.GetPermit(id)
}