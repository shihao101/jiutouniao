package engine

// v8.5.0 G1/P1-5/6/8 格子契约、格子统计与结构化类判定测试——
// docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G1/G2。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestV850CoverageCellsStats 格子派生与统计：类来源（显式 classes 优先→taxonomy 桥接→
// vuln_class 原样兜底）、状态映射（closed/blocked/out_of_scope/open）、分目标闭合率。
func TestV850CoverageCellsStats(t *testing.T) {
	cov := []*store.CoverageEntry{
		// ① 显式 classes：a 目标 CORS 单元，阴性终态 → closed
		{ProjectID: "P", Stage: "s4", Endpoint: "https://a.example.com/api", Param: "origin",
			VulnClass: "跨源", Status: "no_issue_found", ObservedResult: "negative_valid",
			Notes: "基线", Classes: []string{"CORS"}, Targets: []string{"a.example.com"}},
		// ② 旧数据无 classes：b 目标 XSS 条目 → taxonomy 桥接 反射XSS探针 → closed
		{ProjectID: "P", Stage: "s4", Endpoint: "https://b.example.com/search", Param: "q",
			VulnClass: "XSS（反射）", Status: "no_issue_found", ObservedResult: "negative_valid",
			Notes: "基线", Targets: []string{"b.example.com"}},
		// ③ 通道阻断 → blocked
		{ProjectID: "P", Stage: "s4", Endpoint: "https://a.example.com/admin", Param: "",
			VulnClass: "未授权访问", Status: "needs_follow_up", ObservedResult: "channel_blocked",
			Notes: "000", Classes: []string{"未授权/CMS管理面"}, Targets: []string{"a.example.com"}},
		// ④ skipped+invalid → out_of_scope
		{ProjectID: "P", Stage: "s1", Endpoint: "dead.example.com", Param: "",
			VulnClass: "资产测绘（DNS/WHOIS/CT 被动）", Status: "skipped",
			Notes: "WHOIS No match（未注册）", Targets: []string{"dead.example.com"}},
		// ⑤ 非 taxonomy 类（自定义 vuln_class）→ 原样兜底为类
		{ProjectID: "P", Stage: "s4", Endpoint: "https://b.example.com/order", Param: "id",
			VulnClass: "自研风控绕过", Status: "vulnerable", Notes: "差分确证",
			Targets: []string{"b.example.com"}},
	}
	targets := []string{"a.example.com", "b.example.com", "dead.example.com"}
	st := computeCoverageCells(cov, targets)

	if st["cell_total"].(int) != 5 {
		t.Fatalf("cell_total 应为 5（每条目 1 格）: %v", st["cell_total"])
	}
	if st["cell_closed"].(int) != 3 {
		t.Fatalf("cell_closed 应为 3（①②⑤ 三条结论态）: %v", st)
	}
	if st["cell_blocked"].(int) != 1 {
		t.Fatalf("cell_blocked 应为 1: %v", st)
	}
	if st["cell_out_of_scope"].(int) != 1 {
		t.Fatalf("cell_out_of_scope 应为 1: %v", st)
	}
	if st["cell_open"].(int) != 0 {
		t.Fatalf("cell_open 应为 0: %v", st)
	}
	// 闭合率 = closed / (total - out_of_scope) = 3/4 = 0.75
	if r := st["cell_closure_rate"].(float64); r < 0.749 || r > 0.751 {
		t.Fatalf("cell_closure_rate 应为 0.75: %v", r)
	}
	byTarget := st["by_target"].(map[string]map[string]int)
	if byTarget["a.example.com"]["total"] != 2 || byTarget["a.example.com"]["closed"] != 1 {
		t.Fatalf("a 目标分母应为 2、closed 1: %v", byTarget["a.example.com"])
	}
	if byTarget["b.example.com"]["total"] != 2 || byTarget["b.example.com"]["closed"] != 2 {
		t.Fatalf("b 目标 closed 应为 2: %v", byTarget["b.example.com"])
	}
	// min_target_closure：a=1/2=0.5，b=2/2=1.0（dead 为 out_of_scope 不计分母）→ 最小 0.5
	if m := st["min_target_closure"].(float64); m < 0.499 || m > 0.501 {
		t.Fatalf("min_target_closure 应为 0.5: %v", m)
	}
}

// TestV850StructuredClassMatching P1-8：显式 classes 精确匹配；旧数据（无 classes）回退关键字。
func TestV850StructuredClassMatching(t *testing.T) {
	cors := mcgT0Classes[4] // CORS
	csrf := mcgT0Classes[5] // CSRF
	// ① 显式 classes=[CORS]、notes 提及 csrf——结构化判定只认 CORS，不得顶 CSRF 类（L2 消灭）
	e := &store.CoverageEntry{Endpoint: "https://a.example.com/", Notes: "附带你 csrf 检查",
		Classes: []string{"CORS"}}
	if entryMatchesClass(e, csrf) {
		t.Fatalf("显式 classes=[CORS] 不得命中 CSRF 类（L2）")
	}
	if !entryMatchesClass(e, cors) {
		t.Fatalf("显式 classes=[CORS] 应命中 CORS 类")
	}
	// ② 旧数据无 classes：notes 含 csrf 关键字 → 回退关键字命中（兼容路径）
	old := &store.CoverageEntry{Endpoint: "https://a.example.com/", Notes: "csrf 表单 token 判据"}
	if !entryMatchesClass(old, csrf) {
		t.Fatalf("旧数据无 classes 应回退关键字命中 CSRF")
	}
	// ③ 旧数据且关键字全不命中 → 不命中
	none := &store.CoverageEntry{Endpoint: "https://a.example.com/", Notes: "无关内容"}
	if entryMatchesClass(none, csrf) {
		t.Fatalf("无关键字不得命中")
	}
}

// TestV850SurfaceGate P2-10：surface 方法账收口门——缺失拦截、缺维点名、完整放行。
func TestV850SurfaceGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-SURF", Name: "surface 门", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	// ① surface.json 缺失 → 拦截并给解析器命令
	issues := o.surfaceGateIssues(p, "s4")
	if len(issues) == 0 || !strings.Contains(issues[0], "surface 方法账缺失") {
		t.Fatalf("surface.json 缺失应拦截: %v", issues)
	}
	if !strings.Contains(issues[0], "surface_recon.py") {
		t.Fatalf("应给出解析器命令: %v", issues)
	}
	// ② 五维齐但 js_api 维 unknown → 点名缺维
	_, _ = o.exec.WriteFile(p.ID, "surface.json", `{"version":"1.0.0","dimensions":{
		"dns":{"method":"evidence:s2-subfinder.txt","unknown":false},
		"ports":{"method":"evidence:s2-nmap.txt","unknown":false},
		"paths":{"method":"evidence:s4-ffuf.json","unknown":false},
		"params":{"method":"evidence:s4-arjun.txt","unknown":false},
		"js_api":{"method":"unknown","unknown":true}}}`)
	issues = o.surfaceGateIssues(p, "s4")
	if len(issues) == 0 || !strings.Contains(issues[0], "js_api") {
		t.Fatalf("缺维应点名 js_api: %v", issues)
	}
	// ③ 五维完整 + 证据文件真实存在 → 零拦截（终审 I-1 证据回溯核验）
	for _, ev := range []string{"evidence/s2-subfinder.txt", "evidence/s2-nmap.txt", "evidence/s4-ffuf.json", "evidence/s4-arjun.txt", "evidence/s2-js-endpoints.txt"} {
		_, _ = o.exec.WriteFile(p.ID, ev, "probe evidence")
	}
	_, _ = o.exec.WriteFile(p.ID, "surface.json", `{"version":"1.0.0","dimensions":{
		"dns":{"method":"evidence:s2-subfinder.txt","unknown":false,"source_files":["s2-subfinder.txt"]},
		"ports":{"method":"evidence:s2-nmap.txt","unknown":false,"source_files":["s2-nmap.txt"]},
		"paths":{"method":"evidence:s4-ffuf.json","unknown":false,"source_files":["s4-ffuf.json"]},
		"params":{"method":"evidence:s4-arjun.txt","unknown":false,"source_files":["s4-arjun.txt"]},
		"js_api":{"method":"evidence:s2-js-endpoints.txt","unknown":false,"source_files":["s2-js-endpoints.txt"]}}}`)
	if issues := o.surfaceGateIssues(p, "s4"); len(issues) != 0 {
		t.Fatalf("五维完整应放行: %v", issues)
	}
	// ④ 单目标项目豁免
	p1 := &store.Project{ID: "P-V850-SURF1", Name: "单目标", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p1)
	if issues := o.surfaceGateIssues(p1, "s4"); len(issues) != 0 {
		t.Fatalf("单目标项目应豁免: %v", issues)
	}
}
