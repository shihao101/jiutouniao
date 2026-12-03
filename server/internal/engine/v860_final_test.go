package engine

// v8.6.0 终审修复轮 RED 测试——F3/F4/F6/F7/F8 五条 Important。
// docs/优化方案_单目标攻击决策与深度预算总案_v8.6.0_20261202.md 为规格权威。

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

func v860FinalOrchestrator(t *testing.T) *Orchestrator {
	ap, st := testApprover(t)
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	cfg.DataDir = dir
	cfg.Engine.PerTargetRounds = 10
	return &Orchestrator{store: st, exec: newTestExec(t, dir), bus: events.NewBus(), cfg: cfg,
		llm: llm.NewMock(), tokens: map[string]int64{}, approver: ap}
}

// TestV860F3BranchTargetAndOutcome F3：branch 含目标键；闭合时回填 outcome=revived/closed。
func TestV860F3BranchTargetAndOutcome(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-F3", Name: "F3", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	o.recordDecision(p, "s4", &store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/api", VulnClass: "业务逻辑", Status: "needs_follow_up",
		Notes: "x", Count: 1, Targets: []string{"a.com"}})
	raw, _ := o.exec.ReadFile(p.ID, "decisions.json")
	if !strings.Contains(raw, "\"branch\":\"a.com|") {
		t.Fatalf("branch 应以目标键开头: %.300s", raw)
	}
	if !strings.Contains(raw, "\"outcome\":\"open\"") {
		t.Fatalf("开放态条目应带 outcome=open: %.300s", raw)
	}
	// 同分支闭合 → 回填 outcome=closed
	o.recordDecision(p, "s4", &store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/api", VulnClass: "业务逻辑", Status: "no_issue_found",
		Notes: "闭合", Count: 2, Targets: []string{"a.com"}, ObservedResult: "negative_valid"})
	raw, _ = o.exec.ReadFile(p.ID, "decisions.json")
	if strings.Count(raw, "\"outcome\":\"closed\"") < 2 {
		t.Fatalf("同分支两条目均应回填 closed: %.400s", raw)
	}
}

// TestV860F3ReviveWiring F3：剪枝分支遇新凭据事实 → upsert_fact 触发复活回填。
func TestV860F3ReviveWiring(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-REV", Name: "复活接线", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// 造一条 PRUNE 决策
	o.recordDecision(p, "s4", &store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/api", VulnClass: "业务逻辑", Status: "needs_follow_up",
		Notes: "多次尝试未闭合", Count: 4, Targets: []string{"a.com"}})
	// 强制改 decision=PRUNE（测试直改账本以模拟剪枝态）
	raw, _ := o.exec.ReadFile(p.ID, "decisions.json")
	raw = strings.Replace(raw, "\"decision\":\"BFS_RECON\"", "\"decision\":\"PRUNE\"", 1)
	_, _ = o.exec.WriteFile(p.ID, "decisions.json", raw)
	// 新凭据事实 → upsert_fact 触发复活
	o.dispatch(context.Background(), p, "s5", llm.ToolCall{Name: "upsert_fact",
		Arguments: mustJSON(t, map[string]any{"key": "cred-found", "value": "获取到测试凭据（掩码）", "confidence": "tentative"})})
	raw, _ = o.exec.ReadFile(p.ID, "decisions.json")
	if !strings.Contains(raw, "\"outcome\":\"revived\"") {
		t.Fatalf("新凭据事实应回填 outcome=revived: %.400s", raw)
	}
}

// TestV860F4UpdateFindingBypass F4：update_finding 回写确证须过同款梯级校验。
func TestV860F4UpdateFindingBypass(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-F4", Name: "回写绕过", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	r := dispatchV860TestRecordFinding(t, o, p, "F-B1", "RCE 系", "确证", 1, "命令执行成功，未落证据")
	if !strings.Contains(r, "影响梯级门") {
		t.Fatalf("前置：登记时应被降级疑似: %s", r)
	}
	fs, _ := o.store.ListFindings(p.ID)
	// 回写确证（无证据）→ 应拒绝而非放行
	r2 := o.dispatch(context.Background(), p, "s5", llm.ToolCall{Name: "update_finding",
		Arguments: mustJSON(t, map[string]any{"id": fs[0].ID, "confidence": "确证",
			"reason": "复测已确认影响"})})
	if !strings.Contains(r2, "影响梯级门") {
		t.Fatalf("回写确证无证据应被梯级门拦截: %s", r2)
	}
	// 带证据引用 → 放行
	r3 := o.dispatch(context.Background(), p, "s5", llm.ToolCall{Name: "update_finding",
		Arguments: mustJSON(t, map[string]any{"id": fs[0].ID, "confidence": "确证",
			"detail_append": "evidence/s5-rce.txt 实测回显", "reason": "补端到端证据"})})
	if strings.Contains(r3, "影响梯级门") {
		t.Fatalf("带证据引用应放行: %s", r3)
	}
}

// TestV860F6StateFilter F6：深链加成只认活跃态卡（dispositioned 不加成）。
func TestV860F6StateFilter(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-F6", Name: "State 过滤", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	_ = o.store.UpsertCard(&store.CardRecord{ProjectID: p.ID, Stage: "s5", Class: "凭据复用路径",
		Target: "F-1", State: "dispositioned", Outcome: "primitive_chain", Distance: 1})
	if got := o.deepChainBudgetBonus(p); got != 0 {
		t.Fatalf("已处置卡不应加成: %d", got)
	}
	_ = o.store.UpsertCard(&store.CardRecord{ProjectID: p.ID, Stage: "s5", Class: "数据导出影响证明",
		Target: "F-2", State: "queued", Outcome: "primitive_chain", Distance: 1})
	if got := o.deepChainBudgetBonus(p); got <= 0 {
		t.Fatalf("活跃卡应加成: %d", got)
	}
}

// TestV860F7PoolTotalMultiTarget F7：双池总额与运行时口径一致（多目标放大）。
func TestV860F7PoolTotalMultiTarget(t *testing.T) {
	o := v860FinalOrchestrator(t)
	p := &store.Project{ID: "P-V860-F7", Name: "多目标总额", Authorized: true,
		Target:            "https://a.com\nhttps://b.com\nhttps://c.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	pack := o.buildContextPack(p, "s4")
	want := stageBudget(o.cfg.Engine.MaxStageIterations, "s4", 3, o.cfg.Engine.PerTargetRounds)
	// 提示行总额应等于运行时预算（3 目标：120+2×10=140）
	if !strings.Contains(pack, fmt.Sprintf("总额 %d 轮", want)) {
		t.Fatalf("双池行总额应=运行时预算 %d: %.400s", want, pack)
	}
}

// dispatchV860TestRecordFindingWithPrims 测试助手：带 primitives 落库 finding 并触发链卡。
func dispatchV860TestRecordFindingWithPrims(t *testing.T, o *Orchestrator, p *store.Project, id, sev, conf string, rank int, detail string, prims []string) string {
	args := map[string]any{"title": "测试发现 " + id, "severity": sev, "confidence": conf,
		"impact_rank": fmt.Sprintf("%d", rank), "detail": detail,
		"primitives":  strings.Join(prims, "/")}
	return o.dispatch(context.Background(), p, "s5", llm.ToolCall{Name: "record_finding", Arguments: mustJSON(t, args)})
}

// TestV860F8ProjectLevelPresent F8：链 present 取项目级并集且去重——重复标注不虚降距离。
func TestV860F8ProjectLevelPresent(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-F8", Name: "项目级 present", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// F1 落库 finding（primitives=READ,SQLI）→ 触发卡 present={READ,SQLI} 距离 4
	if n := dispatchV860TestRecordFindingWithPrims(t, o, p, "F-1", "中", "疑似", 6,
		"发现注入与 SSRF 面", []string{"SQLI", "SSRF"}); !strings.Contains(n, "距 RCE 原语数 4") {
		t.Fatalf("前置：READ+SQLI 距离 4: %s", n)
	}
	// F2 落库 finding（EXEC×5 重复标注 + WRITE + AUTHZ）→ 触发卡项目级 present
	// 去重 {READ,SQLI,EXEC,WRITE,AUTHZ} → 距离 1（重复标注不得虚降距离）
	if n2 := dispatchV860TestRecordFindingWithPrims(t, o, p, "F-2", "高", "疑似", 6,
		 "获得写入与越权面", []string{"EXEC", "EXEC", "EXEC", "EXEC", "EXEC", "WRITE", "AUTHZ"}); !strings.Contains(n2, "距 RCE 原语数 1") {
		t.Fatalf("项目级去重应距离 1: %s", n2)
	}
	// S8 草稿含链四态消费行
	o.s8EngineDrafts(p)
	draft, _ := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if !strings.Contains(draft, "攻击链四态") {
		t.Fatalf("S8 草稿应含链四态统计: %.300s", draft)
	}
}
