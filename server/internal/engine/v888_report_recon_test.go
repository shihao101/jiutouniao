package engine

// v8.8.0 P0-06 报告数据对账回归测试（方案《九头鸟智能体深度优化改造方案》§14.1 P0-06/§2.3）：
// 报告数字来自结构化数据和确定性统计（方案 §2.3 一个报告数据源）——报告显式声明的关键数字
// 必须与引擎统计（keyFigures：端点/矩阵单元/发现/证据文件/时间线/资产）一致；声明不一致的
// 收口被确定性拦截（审计实证 128/124、26/23、69/73 三案手写漂移；方案 §12.3：报告数字错误数
// 目标 0）。修复前只有条目级正反对账（R- 条目↔findings 1:1），数字级漂移无引擎校验。

import (
	"strconv"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func v888ReconProject(t *testing.T) (*Orchestrator, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-RECON", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	// 台账事实：2 端点 × 2 覆盖单元 + 1 确证发现 + 1 证据文件
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "管理面未鉴权",
		Severity: "中", Detail: "匿名可达", Confidence: "确证"}); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"/admin", "/api"} {
		if _, err := st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: ep,
			VulnClass: "未授权访问", Status: "no_issue_found"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-admin.txt", "HTTP/1.1 200 OK"); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	return o, p
}

// TestV888ReportKeyFigureMismatchBlocked P0-06：报告声明的关键数字与引擎统计不一致 →
// s8 确定性门拦截并给出引擎权威值。
func TestV888ReportKeyFigureMismatchBlocked(t *testing.T) {
	o, p := v888ReconProject(t)
	kf := o.keyFigures(p.ID)
	t.Logf("引擎统计: endpoints=%v coverage=%v findings=%v evidence_files=%v",
		kf["endpoints"], kf["coverage_units"], kf["findings"], kf["evidence_files"])
	if _, err := o.exec.WriteFile(p.ID, "report.md",
		"# 测试报告\n\n## 关键数字\n- 端点数（去重）: 9\n- 发现数: 4\n- 证据文件数: 12\n"); err != nil {
		t.Fatal(err)
	}
	issues := o.deterministicGate(p, "s8")
	hit := 0
	for _, iss := range issues {
		if strings.Contains(iss, "关键数字对账") {
			hit++
		}
	}
	if hit == 0 {
		t.Fatalf("报告数字与引擎统计不一致应在 s8 收口门拦截，实得 %v", issues)
	}
	// 拦截文案必须给出引擎权威值（模型可据此修正，不靠猜）
	joined := strings.Join(issues, "\n")
	for _, label := range []string{"端点数", "发现数", "证据文件数"} {
		if !strings.Contains(joined, label) {
			t.Fatalf("拦截文案应指明漂移标签 %s: %s", label, truncateText(joined, 400))
		}
	}
}

// TestV888ReportKeyFigureConsistentPasses P0-06：报告数字与引擎统计一致（从 keyFigures
// 誊写）→ 对账门放行；报告不含数字标签时不虚构要求（无标签零拦截）。
func TestV888ReportKeyFigureConsistentPasses(t *testing.T) {
	o, p := v888ReconProject(t)
	kf := o.keyFigures(p.ID)
	report := "# 测试报告\n\n## 关键数字\n"
	report += "- 端点数（去重）: " + iStr(kf["endpoints"]) + "\n"
	report += "- 覆盖矩阵单元数: " + iStr(kf["coverage_units"]) + "\n"
	report += "- 发现数: " + iStr(kf["findings"]) + "\n"
	report += "- 证据文件数: " + iStr(kf["evidence_files"]) + "\n"
	if _, err := o.exec.WriteFile(p.ID, "report.md", report); err != nil {
		t.Fatal(err)
	}
	for _, iss := range o.deterministicGate(p, "s8") {
		if strings.Contains(iss, "关键数字对账") {
			t.Fatalf("一致数字不应拦截: %s", iss)
		}
	}
	// 无标签报告 → 不虚构要求
	if _, err := o.exec.WriteFile(p.ID, "report.md", "# 测试报告\n\n（正文略）\n"); err != nil {
		t.Fatal(err)
	}
	for _, iss := range o.deterministicGate(p, "s8") {
		if strings.Contains(iss, "关键数字对账") {
			t.Fatalf("无数字标签不应拦截: %s", iss)
		}
	}
}

// TestV888ReportSubsetLabelsNotConfused P0-06：子集计数（高危发现数）不与总数对账混淆——
// 报告写「高危发现数: 1」不等于发现总数，不得误拦。
func TestV888ReportSubsetLabelsNotConfused(t *testing.T) {
	o, p := v888ReconProject(t)
	kf := o.keyFigures(p.ID)
	report := "# 测试报告\n\n- 高危发现数: 0\n- 疑似发现数: 0\n- 发现数: " + iStr(kf["findings"]) + "\n"
	if _, err := o.exec.WriteFile(p.ID, "report.md", report); err != nil {
		t.Fatal(err)
	}
	for _, iss := range o.deterministicGate(p, "s8") {
		if strings.Contains(iss, "关键数字对账") {
			t.Fatalf("子集标签不得与总数混淆误拦: %s", iss)
		}
	}
}

// iStr keyFigures 的 int 取值渲染（测试辅助）。
func iStr(v any) string {
	switch n := v.(type) {
	case int:
		return strconv.FormatInt(int64(n), 10)
	case int64:
		return strconv.FormatInt(n, 10)
	}
	return "0"
}
