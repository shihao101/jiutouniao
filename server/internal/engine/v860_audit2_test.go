package engine

// v8.6.0 第二轮自证——终审重点区未探测项。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestV860LessonsHistEmptyBehaviorClass 空 BehaviorClass 的教训不得按类误配（含空串语义）。
func TestV860LessonsHistEmptyBehaviorClass(t *testing.T) {
	lessons := []*store.LessonRecord{
		{Text: "该栈上此打法无效", BehaviorClass: "", Stack: ""}, // 空 behavior：只按文本关键词
	}
	// 文本含"无效"→ 命中同类 → 0.3
	got := TDILessonsHistorical("任意类", lessons)
	if got != 0.5 {
		t.Fatalf("空 BehaviorClass 且类不匹配时不得命中（应默认 0.5）: %v", got)
	}
}

// TestV860LessonsHistClassMatch 类匹配时按结果关键词计分。
func TestV860LessonsHistClassMatch(t *testing.T) {
	lessons := []*store.LessonRecord{
		{Text: "注入类单发+硬判据可行", BehaviorClass: "injection-flow", Stack: "mysql"},
	}
	if got := TDILessonsHistorical("注入（布尔盲）", lessons); got != 0.7 {
		t.Fatalf("类匹配+可行关键词应 0.7: %v", got)
	}
	lessons2 := []*store.LessonRecord{
		{Text: "注入类 WAF 族盲态走不通", BehaviorClass: "rate-limited", Stack: ""},
	}
	if got := TDILessonsHistorical("注入（时间盲）", lessons2); got != 0.3 {
		t.Fatalf("类匹配+失败关键词应 0.3: %v", got)
	}
}

// TestV860DecisionsStageScope 决策账本只记攻击决策阶段（s3-s6），资产测绘类与 s1/s2/s8 不记
//（裁定：账本语义=攻击分支决策，测绘/报告不是分支选择）。
func TestV860DecisionsStageScope(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-DEC2", Name: "账本范围", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	// s1 资产测绘类不记
	o.recordDecision(p, "s1", &store.CoverageEntry{ProjectID: p.ID, Stage: "s1",
		Endpoint: "https://a.com/", VulnClass: "资产测绘（DNS/WHOIS/CT 被动）", Status: "no_issue_found", Notes: "x"})
	// s4 漏洞类记录
	o.recordDecision(p, "s4", &store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.com/api", VulnClass: "业务逻辑", Status: "needs_follow_up", Notes: "x", Count: 1})
	raw, err := o.exec.ReadFile(p.ID, "decisions.json")
	if err != nil {
		t.Fatalf("账本应存在: %v", err)
	}
	if strings.Contains(raw, "\"stage\":\"s1\"") {
		t.Fatalf("s1 测绘不应入账本: %s", raw)
	}
	if !strings.Contains(raw, "\"stage\":\"s4\"") {
		t.Fatalf("s4 应入账本: %s", raw)
	}
}

// TestV860ImpactLadderRank3Boundary 梯级门 rank=3 边界（含）生效。
func TestV860ImpactLadderRank3Boundary(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V860-R3B", Name: "rank3 边界", Authorized: true,
		Target: "https://a.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	r := dispatchV860TestRecordFinding(t, o, p, "F-R3", "SQLi 可提数", "确证", 3, "提取到数据，未落证据文件")
	if !strings.Contains(r, "影响梯级门") {
		t.Fatalf("rank=3 应触发梯级门: %s", r)
	}
	// rank=4 → 不触发
	r2 := dispatchV860TestRecordFinding(t, o, p, "F-R4", "SSRF 可达内网", "确证", 4, "内网可达")
	if strings.Contains(r2, "影响梯级门") {
		t.Fatalf("rank=4 不应触发: %s", r2)
	}
}
