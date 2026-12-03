package engine

// v8.5.0 第三轮自证固化——边界行为钉死（畸形 surface 账、多目标条目格子展开、
// classes 单字符串形态、undetermined-only 假设密度、深度归一化空白小写）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

func TestV850SurfaceGateMalformed(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-SURF2", Name: "surface 畸形", Authorized: true,
		Target:            "https://a.com\nhttps://b.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	for _, body := range []string{"not-json{{{", `{"version":"1.0.0"}`, `{"version":"1.0.0","dimensions":{}}`} {
		_, _ = o.exec.WriteFile(p.ID, "surface.json", body)
		issues := o.surfaceGateIssues(p, "s4")
		if len(issues) == 0 || !strings.Contains(issues[0], "不可解析") {
			t.Fatalf("畸形 surface 账 %q 应拦截: %v", body, issues)
		}
	}
}

func TestV850CellsMultiTargetEntryExpansion(t *testing.T) {
	cov := []*store.CoverageEntry{
		{ProjectID: "P", Endpoint: "https://x.com/", VulnClass: "信息泄露", Status: "no_issue_found",
			Notes: "probe", Classes: []string{"敏感文件/备份泄露"}, Targets: []string{"a.com", "b.com"}},
	}
	st := computeCoverageCells(cov, []string{"a.com", "b.com"})
	if st["cell_total"].(int) != 2 {
		t.Fatalf("多目标条目应按目标展开两格: %v", st)
	}
	byT := st["by_target"].(map[string]map[string]int)
	if byT["a.com"]["closed"] != 1 || byT["b.com"]["closed"] != 1 {
		t.Fatalf("两目标各一 closed 格: %v", byT)
	}
	if st["min_target_closure"].(float64) != 1.0 {
		t.Fatalf("min 应为 1.0: %v", st["min_target_closure"])
	}
}

func TestV850ClassesSingleStringForm(t *testing.T) {
	o, _ := v48Orchestrator(t)
	got, msg := o.parseClassesArg("CORS", "CORS")
	if msg != "" || len(got) != 1 || got[0] != "CORS" {
		t.Fatalf("单字符串 classes 应接受: got=%v msg=%q", got, msg)
	}
}

func TestV850HypothesisUndeterminedNotClosed(t *testing.T) {
	defer v850SetCanonical(map[string]*CanonicalHypotheses{
		"越权/IDOR": {Class: "越权/IDOR", DensityMin: 0.8, Families: []string{"F1", "F2"}},
	})()
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-UNDET", Name: "undetermined", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	args := map[string]any{"endpoint": "https://a.com/idor", "vuln_class": "越权/IDOR",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "probe", "depth": "D2",
		"hypotheses": []any{map[string]any{"family": "F1", "result": "undetermined"}}}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "假设密度") {
		t.Fatalf("undetermined-only 假设密度应为 0 并降级: %s", r)
	}
}

func TestV850DepthNormalizeWhitespaceLowercase(t *testing.T) {
	for in, want := range map[string]string{" d5 ": "D5", "d3": "D3", "  d2": "D2", "D5": "D5"} {
		if got := normalizeOOBDepth(in); got != want {
			t.Fatalf("normalize(%q) 应=%s 实=%s", in, want, got)
		}
	}
	if normalizeOOBDepth("") != "" || normalizeOOBDepth("D9") != "" {
		t.Fatalf("空串与越界值应返回空")
	}
}

// TestV850SurfaceGateFiveDimsWhitelist 终审 I-1：五维 key 白名单逐一必在（缺 key 按
// unknown 处理），非 unknown 维的 source_files 至少一项须真实存在（防模型手写绕过）。
func TestV850SurfaceGateFiveDimsWhitelist(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-SURF3", Name: "surface 白名单", Authorized: true,
		Target:            "https://a.com\nhttps://b.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// ① 只写 1 个健康维度 → 其余 4 维按缺 key 拦截（点名）
	_, _ = o.exec.WriteFile(p.ID, "surface.json", `{"version":"1.0.0","dimensions":{
		"dns":{"method":"evidence:s2-subfinder.txt","unknown":false,"source_files":["s2-subfinder-ct.txt"]}}}`)
	issues := o.surfaceGateIssues(p, "s4")
	if len(issues) == 0 || !strings.Contains(issues[0], "缺维") {
		t.Fatalf("仅一维应按缺 key 拦截: %v", issues)
	}
	for _, dim := range []string{"ports", "paths", "params", "js_api"} {
		if !strings.Contains(issues[0], dim) {
			t.Fatalf("缺维应点名 %s: %v", dim, issues)
		}
	}
	// ② 健康维 source_files 引用不存在的证据文件 → 按 unknown 处理（防手写绕过）
	_, _ = o.exec.WriteFile(p.ID, "surface.json", `{"version":"1.0.0","dimensions":{
		"dns":{"method":"evidence:s2-fake.txt","unknown":false,"source_files":["s2-fake.txt"]}}}`)
	issues = o.surfaceGateIssues(p, "s4")
	if len(issues) == 0 || !strings.Contains(issues[0], "dns") {
		t.Fatalf("证据文件不存在应按 unknown 拦截并点名 dns: %v", issues)
	}
}

// TestV850InvalidRequiresEvidence 终审 I-3：invalid/out_of_scope 免测写侧须证据——
// skipped+无效目标关键词但 notes 未引用真实存在的证据文件时拒收（免测举证责任倒置）。
func TestV850InvalidRequiresEvidence(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-INV", Name: "invalid 证据门", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	// ① 无证据引用 → 拒收
	args := map[string]any{"endpoint": "https://dead.com/", "vuln_class": "资产测绘（DNS/WHOIS/CT 被动）",
		"status": "skipped", "notes": "WHOIS：No match（未注册）reason=invalid_target"}
	r := o.dispatch(context.Background(), p, "s1", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "证据") {
		t.Fatalf("invalid 免测无证据应拒收: %s", r)
	}
	// ② 引用不存在的证据文件 → 拒收
	args2 := map[string]any{"endpoint": "https://dead.com/", "vuln_class": "资产测绘（DNS/WHOIS/CT 被动）",
		"status": "skipped", "notes": "WHOIS No match reason=invalid_target evidence/s1-whois-fake.txt"}
	r2 := o.dispatch(context.Background(), p, "s1", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r2, "证据") {
		t.Fatalf("证据文件不存在应拒收: %s", r2)
	}
	// ③ 证据文件真实存在 → 放行
	_, _ = o.exec.WriteFile(p.ID, "evidence/s1-whois.txt", "No match for domain")
	args3 := map[string]any{"endpoint": "https://dead.com/", "vuln_class": "资产测绘（DNS/WHOIS/CT 被动）",
		"status": "skipped", "notes": "WHOIS No match reason=invalid_target evidence/s1-whois.txt"}
	r3 := o.dispatch(context.Background(), p, "s1", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args3)})
	if !strings.Contains(r3, "覆盖矩阵已更新") {
		t.Fatalf("有真实证据应放行: %s", r3)
	}
}

// TestV850ClassesCapPerEntry 终审 I-6：单条 classes ≤3——多声明即 L2 由隐式变显式，
// 无上限时一条条目可声明全部 8 个 T0 类顶满目标×类矩阵。
func TestV850ClassesCapPerEntry(t *testing.T) {
	o, _ := v48Orchestrator(t)
	args := map[string]any{"endpoint": "https://a.com/", "vuln_class": "CORS",
		"status": "no_issue_found", "observed_result": "negative_valid", "notes": "cap 测试",
		"classes": []any{"CORS", "CSRF", "点击劫持", "开放重定向"}}
	p := &store.Project{ID: "P-V850-CAP", Name: "classes 上限", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "上限") {
		t.Fatalf("单条 4 类应拒收并说明上限: %s", r)
	}
	// 恰好 3 类 → 放行
	args2 := map[string]any{"endpoint": "https://a.com/", "vuln_class": "CORS",
		"status": "no_issue_found", "observed_result": "negative_valid", "notes": "cap 测试 3 类",
		"classes": []any{"CORS", "CSRF", "点击劫持"}}
	r2 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r2, "覆盖矩阵已更新") {
		t.Fatalf("3 类应放行: %s", r2)
	}
}

// TestV850CellsWiredToDraftAndReceipt 终审 I-4：格子账本读侧接线——s8 引擎草稿含
// coverageCells 统计块；update_coverage 回执含格子前沿行（非死代码）。
func TestV850CellsWiredToDraftAndReceipt(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-WIRE", Name: "接线", Authorized: true,
		Target:            "https://a.com\nhttps://b.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/x", VulnClass: "信息泄露", Status: "no_issue_found",
		Notes: "基线", ObservedResult: "negative_valid", Classes: []string{"敏感文件/备份泄露"}, Targets: []string{"a.com"}})

	// ① s8 引擎草稿含格子统计块（写盘文件）
	o.s8EngineDrafts(p)
	raw, err := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if err != nil {
		t.Fatalf("引擎草稿应存在: %v", err)
	}
	if !strings.Contains(raw, "格子统计") {
		t.Fatalf("s8 引擎草稿应含 coverageCells 统计块: %.200s", raw)
	}
	// ② update_coverage 回执含格子前沿行
	args := map[string]any{"endpoint": "https://b.com/y", "vuln_class": "业务逻辑",
		"status": "needs_follow_up", "notes": "wire 测试 observed_result=not_tested", "observed_result": "not_tested", "classes": []any{"业务逻辑"}, "targets": []any{"b.com"}}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "格子前沿") {
		t.Fatalf("update_coverage 回执应含格子前沿行: %s", r)
	}
}
