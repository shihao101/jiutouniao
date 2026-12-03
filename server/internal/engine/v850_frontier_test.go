package engine

// v8.5.0 R1/R2（P3-13/14）前沿队列与跨目标复用测试。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TestV850CellFrontier 公平份额排序：低于最低闭合率的目标优先；blocked 先于 open；空队列=收敛。
func TestV850CellFrontier(t *testing.T) {
	cov := []*store.CoverageEntry{
		// a 目标：1 closed / 1 open → closure 0.5 ≥ 0.5 不低于份额
		{ProjectID: "P", Stage: "s4", Endpoint: "https://a.example.com/x", VulnClass: "CORS",
			Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "基线", Classes: []string{"CORS"}, Targets: []string{"a.example.com"}},
		{ProjectID: "P", Stage: "s4", Endpoint: "https://a.example.com/y", VulnClass: "业务逻辑",
			Status: "not_tested", Notes: "", Classes: []string{"业务逻辑"}, Targets: []string{"a.example.com"}},
		// b 目标：0 closed / 2 open+blocked → closure 0 < 0.5 优先
		{ProjectID: "P", Stage: "s4", Endpoint: "https://b.example.com/p", VulnClass: "业务逻辑",
			Status: "needs_follow_up", ObservedResult: "channel_blocked", Notes: "000", Classes: []string{"业务逻辑"}, Targets: []string{"b.example.com"}},
		{ProjectID: "P", Stage: "s4", Endpoint: "https://b.example.com/q", VulnClass: "认证/会话",
			Status: "not_tested", Notes: "", Classes: []string{"认证/会话"}, Targets: []string{"b.example.com"}},
	}
	frontier := BuildCellFrontier(cov, []string{"a.example.com", "b.example.com"}, 0.5)
	if len(frontier) != 3 {
		t.Fatalf("open/blocked 格应 3 个: %+v", frontier)
	}
	if frontier[0].Target != "b.example.com" {
		t.Fatalf("低于公平份额的 b 目标应优先: %+v", frontier)
	}
	// b 内 blocked 先于 open
	if frontier[0].State != cellBlocked || frontier[1].State != cellOpen {
		t.Fatalf("blocked 重探义务应先于 open: %+v", frontier[:2])
	}
	// 全闭合 → 空队列=收敛判据
	closed := []*store.CoverageEntry{
		{ProjectID: "P", Stage: "s4", Endpoint: "https://a.example.com/x", VulnClass: "CORS",
			Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "", Classes: []string{"CORS"}, Targets: []string{"a.example.com"}},
	}
	if line := CellFrontierLine(closed, []string{"a.example.com"}, 0.5, 3); !strings.Contains(line, "收敛判据=队列空") {
		t.Fatalf("空队列应输出收敛判据: %s", line)
	}
	// 摘要行包含待派发数与目标计数
	if line := CellFrontierLine(cov, []string{"a.example.com", "b.example.com"}, 0.5, 3); !strings.Contains(line, "待派发 3") {
		t.Fatalf("摘要行应含待派发数: %s", line)
	}
}

// TestV850ReuseValidation R2：T0 探针类复用放行、EXT 深度类复用拒绝。
func TestV850ReuseValidation(t *testing.T) {
	// T0 类复用 → 放行
	if err := validateCellReuse([]string{"CORS"}, "同栈复用 reused_from:a.example.com；同栈判定 tech=nginx/wp"); err != "" {
		t.Fatalf("T0 探针类复用应放行: %s", err)
	}
	// EXT 深度类复用 → 拒绝
	err := validateCellReuse([]string{"越权/IDOR"}, "reused_from:a.example.com")
	if err == "" || !strings.Contains(err, "越权/IDOR") || !strings.Contains(err, "逐目标") {
		t.Fatalf("EXT 深度类复用应拒绝: %s", err)
	}
	// 无复用标记 → 放行
	if err := validateCellReuse([]string{"越权/IDOR"}, "逐目标差分实测"); err != "" {
		t.Fatalf("无复用标记应放行: %s", err)
	}
}

// TestV850ReuseViaDispatch 写侧集成：EXT 类 reused_from 走 update_coverage 直接拒收。
func TestV850ReuseViaDispatch(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-REUSE", Name: "复用门", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	args := map[string]any{"endpoint": "https://b.example.com/api", "vuln_class": "越权/IDOR",
		"classes": []any{"越权/IDOR"}, "status": "no_issue_found", "observed_result": "negative_valid",
		"notes": "同栈复用 reused_from:a.example.com"}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "复用只豁免") {
		t.Fatalf("EXT 类复用应写侧拒绝: %s", r)
	}
}

// TestV850LadderStatsBlock P3-15：到达梯级统计——分布与逐目标最高梯级，数字引擎生成。
func TestV850LadderStatsBlock(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-LAD", Name: "梯级统计", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/", VulnClass: "信息泄露", Status: "ruled_out",
		Depth: "D1", Notes: "d1", Targets: []string{"a.example.com"}})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s5",
		Endpoint: "https://a.example.com/inj", VulnClass: "SQL注入", Status: "vulnerable",
		Depth: "D3", Notes: "oob 确证", Targets: []string{"a.example.com"}})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://b.example.com/", VulnClass: "未授权访问", Status: "no_issue_found",
		Depth: "D2", Notes: "差分", Targets: []string{"b.example.com"}})
	block := o.ladderStatsBlock(p)
	if !strings.Contains(block, "到达梯级统计") {
		t.Fatalf("应输出梯级统计块: %s", block)
	}
	if !strings.Contains(block, "D1 单发存在性 ×1") || !strings.Contains(block, "D3 OOB 回连确证 ×1") || !strings.Contains(block, "D2 差分对照 ×1") {
		t.Fatalf("应含梯级分布: %s", block)
	}
	if !strings.Contains(block, "a.example.com→D3 OOB 回连确证") || !strings.Contains(block, "b.example.com→D2 差分对照") {
		t.Fatalf("应含逐目标最高梯级: %s", block)
	}
}

// TestV850PrimitiveChainCards P3-16：原语组合自动建卡与单点提示。
func TestV850PrimitiveChainCards(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-CHAIN", Name: "原语链触发", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	note := o.primitiveChainCards(p, "s5", "F-TEST1", []string{"SQLI", "SSRF"})
	if !strings.Contains(note, "数据导出影响证明") {
		t.Fatalf("READ+SQLI 应建数据导出卡: %s", note)
	}
	cards, _ := o.store.ListCards(p.ID)
	if len(cards) != 1 || cards[0].Class != "数据导出影响证明" {
		t.Fatalf("卡应落库: %+v", cards)
	}
	// 去重：同 class 二次触发不再建卡
	note2 := o.primitiveChainCards(p, "s5", "F-TEST2", []string{"READ", "SQLI"})
	if strings.Contains(note2, "[原语链触发]") {
		t.Fatalf("同 class 应去重: %s", note2)
	}
	// 单点原语 → 链缺口提示（不建卡）
	note3 := o.primitiveChainCards(p, "s5", "F-TEST3", []string{"SSRF"})
	if !strings.Contains(note3, "链缺口") {
		t.Fatalf("单点原语应提示链缺口: %s", note3)
	}
	if cards, _ := o.store.ListCards(p.ID); len(cards) != 1 {
		t.Fatalf("单点原语不应建卡: %+v", cards)
	}
	// CRED → 凭据复用路径卡
	if note4 := o.primitiveChainCards(p, "s5", "F-TEST4", []string{"CRED"}); !strings.Contains(note4, "凭据复用路径") {
		t.Fatalf("CRED 应建凭据复用卡: %s", note4)
	}
}

// TestV850ReuseMarkerNormalization R2 加固：复用标记检查须归一化（全角冒号/大小写不可绕过）。
func TestV850ReuseMarkerNormalization(t *testing.T) {
	// 全角冒号形态 REUSED_FROM：——旧行为 ToLower 后含 "reused_from:" 失配 → 绕过
	err := validateCellReuse([]string{"越权/IDOR"}, "同栈复用 REUSED_FROM：a.example.com")
	if err == "" {
		t.Fatalf("全角冒号复用标记应被识别（不得绕过深度类拒绝）")
	}
	// 带空格形态
	if err := validateCellReuse([]string{"越权/IDOR"}, "reused_from： b.example.com"); err == "" {
		t.Fatalf("带空格全角标记应被识别")
	}
}
