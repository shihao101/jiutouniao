package web

// v10.0.0 WEB UI（方案 01-WEB-UI-V1.0 §4）：审计事件只读投影接口回归测试——
// 认证保护 + 跨项目隔离 + 决策/原因码可见（对齐 rt-cards/identities 只读模式）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"jiutouniao/internal/store"
)

func TestV1000AuditEventsAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.AddAuditEvent(&store.AuditEventRecord{ProjectID: "P-AUD",
		TaskID: "T-1", EngineID: "E2", Action: "nmap -sV", Decision: "ALLOW",
		ReasonCode: "OK", Actor: "engine-gateway"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAuditEvent(&store.AuditEventRecord{ProjectID: "P-AUD",
		Action: "hydra", Decision: "DENY", ReasonCode: "RT_NOT_AUTHORIZED",
		Actor: "engine-gateway"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAuditEvent(&store.AuditEventRecord{ProjectID: "P-OTHER",
		Action: "sqlmap", Decision: "ALLOW"}); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	s.authToken = "tok-aud"
	s.cfg.AuthToken = "tok-aud"

	req := httptest.NewRequest("GET", "/api/projects/P-AUD/audit-events", nil)
	req.SetPathValue("id", "P-AUD")
	req.Header.Set("Authorization", "Bearer tok-aud")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleAuditEvents)).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("应 200，实际 %d", w.Code)
	}
	var out []struct {
		ID         string `json:"id"`
		Action     string `json:"action"`
		Decision   string `json:"decision"`
		ReasonCode string `json:"reason_code"`
		EngineID   string `json:"engine_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("P-AUD 应返回 2 条（跨项目隔离），实得 %d", len(out))
	}
	if out[0].Action != "nmap -sV" || out[0].Decision != "ALLOW" {
		t.Fatalf("时间升序首条应为 nmap ALLOW，实得 %+v", out[0])
	}
	if out[1].Decision != "DENY" || out[1].ReasonCode != "RT_NOT_AUTHORIZED" {
		t.Fatalf("拒绝事件应带原因码，实得 %+v", out[1])
	}
}
