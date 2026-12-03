package engine

// v8.6.0 R1/R2/R3/R4 红队链能力测试——docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md §三。

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TestV860ChainDistanceAndStatus R1/R2：原语链卡记录距 RCE 原语数与四态。
func TestV860ChainDistanceAndStatus(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-CH", Name: "链距离", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// READ+SQLI 两个原语 → 距 RCE = 6-2 = 4
	note := o.primitiveChainCards(p, "s5", "F-D1", []string{"SQLI", "SSRF"})
	if !strings.Contains(note, "距 RCE 原语数 4") {
		t.Fatalf("回执应含距 RCE 原语数 4: %s", note)
	}
	cards, _ := o.store.ListCards(p.ID)
	if len(cards) != 1 || cards[0].Distance != 4 {
		t.Fatalf("卡应记录 Distance=4: %+v", cards)
	}
	if cards[0].ChainStatus != "incomplete_discovery" {
		t.Fatalf("新建链卡应为 incomplete_discovery: %s", cards[0].ChainStatus)
	}
	// 四态判定纯函数
	all := map[string]bool{"EXEC": true, "WRITE": true, "SSRF": true, "SQLI": true, "CRED": true, "AUTHZ": true}
	if got := ClassifyChainStatus(all); got != "closed" {
		t.Fatalf("六原语全备应 closed: %s", got)
	}
	partial := map[string]bool{"EXEC": false, "WRITE": true, "SSRF": true, "SQLI": true, "CRED": true, "AUTHZ": true}
	if got := ClassifyChainStatus(partial); got != "combination_failed" {
		t.Fatalf("非 EXEC 原语全测过应 combination_failed: %s", got)
	}
	partial2 := map[string]bool{"EXEC": false, "WRITE": true, "SSRF": true, "SQLI": false, "CRED": true, "AUTHZ": false}
	if got := ClassifyChainStatus(partial2); got != "incomplete_discovery" {
		t.Fatalf("SQLI 未测应 incomplete_discovery: %s", got)
	}
}

// dispatchV860TestRecordFinding 测试助手：经 dispatch 登记 finding。
func dispatchV860TestRecordFinding(t *testing.T, o *Orchestrator, p *store.Project, id, sev, conf string, rank int, detail string) string {
	args := map[string]any{"title": "测试发现 " + id, "severity": sev, "confidence": conf,
		"impact_rank": fmt.Sprintf("%d", rank), "detail": detail}
	return o.dispatch(context.Background(), p, "s5", llm.ToolCall{Name: "record_finding", Arguments: mustJSON(t, args)})
}

// TestV860ImpactLadderGate R3：高危确证无证据 → 降级疑似。
func TestV860ImpactLadderGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-LAD", Name: "梯级门", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	r := dispatchV860TestRecordFinding(t, o, p, "F-L1", "RCE 系", "确证", 1, "命令执行成功，已验证影响")
	if !strings.Contains(r, "疑似") {
		t.Fatalf("rank1 确证无证据应降级疑似: %s", r)
	}
	fs, _ := o.store.ListFindings(p.ID)
	if len(fs) != 1 || fs[0].Confidence != "疑似" {
		t.Fatalf("库内置信度应为疑似: %+v", fs)
	}
	// 有证据引用 → 不降级
	r2 := dispatchV860TestRecordFinding(t, o, p, "F-L2", "RCE 系", "确证", 1, "命令执行成功 evidence/s5-rce.txt EV-1")
	if strings.Contains(r2, "降级") {
		t.Fatalf("有证据引用不应降级: %s", r2)
	}
}

// TestV860DeepChainBudgetBonus R4：距 RCE ≤1 的链卡存在时 s5 预算加成。
func TestV860DeepChainBudgetBonus(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-BON", Name: "深链配额", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	if got := o.deepChainBudgetBonus(p); got != 0 {
		t.Fatalf("无链卡应零加成: %d", got)
	}
	_ = o.store.UpsertCard(&store.CardRecord{ProjectID: p.ID, Stage: "s5", Class: "凭据复用路径",
		Target: "F-1", State: "queued", Outcome: "primitive_chain", Distance: 1})
	if got := o.deepChainBudgetBonus(p); got <= 0 {
		t.Fatalf("距离 1 链卡应触发加成: %d", got)
	}
	// 距离 3 → 无加成
	_ = o.store.UpsertCard(&store.CardRecord{ProjectID: p.ID, Stage: "s5", Class: "数据导出影响证明",
		Target: "F-2", State: "queued", Outcome: "primitive_chain", Distance: 3})
	if got := o.deepChainBudgetBonus(p); got <= 0 {
		t.Fatalf("存在距离 1 卡仍应加成: %d", got)
	}
}
