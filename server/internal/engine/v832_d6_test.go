package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.2 D6：黑板 confirmed 证据校验——无证据指针的 confirmed 降级 tentative + 回执说明
//（兑现 v4.6 R1「confirmed 必须有证据」承诺；guard.enforce_fact_evidence 开关回退）。
func TestV832D6ConfirmedEvidenceGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-D6", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	// 无证据 confirmed → 降 tentative
	got := o.dispatch(testCtx(), p, "s4", mkCall("upsert_fact",
		`{"key":"绕过路径","value":"X-Forwarded-Host 绕过鉴权","confidence":"confirmed"}`))
	if !strings.Contains(got, "tentative") || !strings.Contains(got, "证据") {
		t.Fatalf("无证据 confirmed 应降级 tentative 并说明: %s", got)
	}
	facts, _ := st.ListFacts(p.ID, 10)
	if facts[0].Confidence == "confirmed" {
		t.Fatal("无证据 confirmed 不得落库")
	}
	// 有 EV- 证据指针 → confirmed 通过
	got2 := o.dispatch(testCtx(), p, "s4", mkCall("upsert_fact",
		`{"key":"绕过路径2","value":"EV-ABC123 已确证：X-Forwarded-Host 绕过鉴权","confidence":"confirmed"}`))
	if !strings.Contains(got2, "confirmed") {
		t.Fatalf("有证据指针 confirmed 应通过: %s", got2)
	}
	// 开关 off → 原样放行
	off := false
	o.cfg.Guard.EnforceFactEvidence = &off
	got3 := o.dispatch(testCtx(), p, "s4", mkCall("upsert_fact",
		`{"key":"绕过路径3","value":"无证据声明","confidence":"confirmed"}`))
	if !strings.Contains(got3, "confirmed") {
		t.Fatalf("开关 off 应回旧口径: %s", got3)
	}
}
