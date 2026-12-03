package engine

// v9.4.0 P0-02 PEP 切片回归测试（方案 V1.0 §4.3/§4.4/§4.5）：
//   P1 规范化 ActionDigest——摘要输入经全角/空白/大小写归一（规范化后摘要一致；
//      未规范化变体不得产生不同摘要绕过绑定）。
//   P2 PEP-05 并发原子消费——同一 max_execution_count=1 工单并发消费最多一个成功。
//   P3 PEP-07 未知工具默认 DENY 并留审计（不可由模型自选风险级别）。

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// TestP1NormalizedDigest 规范化摘要：全角/多余空白/大小写变体 → 同一摘要。
func TestP1NormalizedDigest(t *testing.T) {
	d1 := approvalDigest("s5", "写探针 CANARY-a", "L1")
	// 全角变体（Ｓ５ ＋ 全角空格）
	d2 := approvalDigest("Ｓ５", "写探针　ＣＡＮＡＲＹ－ａ", "Ｌ１")
	// 多余空白 + 大小写变体
	d3 := approvalDigest(" S5 ", "  写探针 canary-A  ", "l1")
	if d1 != d2 || d1 != d3 {
		t.Fatalf("规范化后摘要应一致: %s / %s / %s", d1, d2, d3)
	}
	// 实质不同动作 → 不同摘要
	d4 := approvalDigest("s5", "写探针 CANARY-b", "L1")
	if d1 == d4 {
		t.Fatal("不同动作摘要不得相同")
	}
}

// TestP2ConsumeApprovalAtomic PEP-05：并发消费 max=1 工单恰好一个成功；过期工单拒绝。
func TestP2ConsumeApprovalAtomic(t *testing.T) {
	o, st := v888WithApprover(t)
	p := &store.Project{ID: "P-V940-PEP", Target: "https://t.example.com", Authorized: true,
		AutoApprove: "all", Status: "paused"}
	_ = st.SaveProject(p)
	// 建一张已批准工单（max=1）
	decision, err := o.approver.Request(context.Background(), p.ID, "s5", "写探针 CANARY-atomic", "L1")
	if err != nil || decision == "" {
		t.Fatalf("建单应批准: %v", err)
	}
	aps, _ := st.ListApprovals(p.ID)
	var ap *store.Approval
	for _, x := range aps {
		if x.Status == "approved" && strings.Contains(x.Action, "CANARY-atomic") {
			ap = x
		}
	}
	if ap == nil {
		t.Fatal("应存在已批准工单")
	}
	// v9.5.1：批准即消费（B2）——工单 ExecutionCount 已为 1/1（单次扣减落库）；
	// 并发消费同一工单最多一次成功的语义由批准时原子扣减 + 后续拒绝共同承载。
	if ap.ExecutionCount != 1 {
		t.Fatalf("PEP-05 批准即消费应扣减 1/1，实得 %d", ap.ExecutionCount)
	}
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- len(o.approver.ConsumeApproval(ap.ID))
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
	if success != 0 {
		t.Fatalf("批准已消费后并发重消费应全部拒绝，实得 %d 成功", success)
	}
	// 二次消费 → 配额耗尽拒绝（QUOTA/CONSUMED 均为重放拒绝形态）
	if errTxt := o.approver.ConsumeApproval(ap.ID); errTxt == "" ||
		(!strings.Contains(errTxt, "CONSUMED") && !strings.Contains(errTxt, "QUOTA_EXCEEDED")) {
		t.Fatalf("消费后重放应拒绝: %s", errTxt)
	}
	// 过期工单消费拒绝
	past := time.Now().Add(-time.Minute)
	ap2 := &store.Approval{ProjectID: p.ID, Stage: "s5", Action: "写探针 CANARY-exp", Risk: "L1",
		Status: "approved", ExpiresAt: &past, MaxExecutionCount: 1}
	if _, err := st.AddApproval(ap2); err != nil {
		t.Fatal(err)
	}
	if errTxt := o.approver.ConsumeApproval(ap2.ID); errTxt == "" || !strings.Contains(errTxt, "EXPIRED") {
		t.Fatalf("过期工单消费应拒绝: %s", errTxt)
	}
}

// TestP3UnknownToolDenyAudited PEP-07：未知工具默认 DENY 且留审计（不可自选风险级别）。
func TestP3UnknownToolDenyAudited(t *testing.T) {
	o, st, p := v889Orch(t)
	res := o.dispatch(context.Background(), p, "s4", mkCall("totally_unknown_tool", `{"cmd":"x"}`))
	if !strings.Contains(res, "未知工具") && !strings.Contains(res, "不支持") {
		t.Fatalf("未知工具应 DENY: %s", truncateText(res, 160))
	}
	evs, _ := st.ListEvidence("P-V889")
	hit := false
	for _, e := range evs {
		if e.ApprovedBy == "unknown-tool-gate" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("未知工具拒绝必须留审计（approved_by=unknown-tool-gate）")
	}
}
