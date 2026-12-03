package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.2 D4：s7 交付物存在性门——影响评估等交付物缺失 → 确定性门拦截（文案点名名目）。
func TestV832D4S7DeliverableGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-D4", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z",
		StageStates: map[string]*store.StageState{"s7": {Status: "running"}}}
	_ = st.SaveProject(p)
	issues := o.s7DeliverableIssues(p)
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, ";"), "影响评估") {
		t.Fatalf("缺影响评估等交付物应被点名: %v", issues)
	}
	off := false
	o.cfg.Guard.EnforceS7Deliverables = &off
	if issues := o.s7DeliverableIssues(p); len(issues) != 0 {
		t.Fatalf("开关 off 应回退（不拦）: %v", issues)
	}
}

// v8.3.2 D5：SARIF 语义修正——uri=finding 端点（非阶段名）+ rules 数组齐备。
func TestV832D5SarifSemantics(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-D5", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	_, _ = st.AddFinding(&store.Finding{ProjectID: p.ID, Title: "SQLi", Severity: "高",
		TargetRef: "https://t.example.edu.cn/login", CWE: "CWE-89"})
	_ = os.MkdirAll(filepath.Join(o.cfg.DataDir, p.ID), 0o750) // 生产由 StartProject 创建，测试补齐
	o.exportArtifacts(p)
	raw, err := os.ReadFile(filepath.Join(o.cfg.DataDir, p.ID, "findings.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "https://t.example.edu.cn/login") {
		t.Fatal("SARIF uri 应为 finding 端点而非阶段名")
	}
	if !strings.Contains(s, `"rules"`) {
		t.Fatal("SARIF 应含 rules 数组")
	}
}
