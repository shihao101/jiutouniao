package web

// v9.2.2 红队任务卡 Web 只读接口回归测试（对齐 identities 只读模式：
// 认证保护 + 跨项目隔离 + 状态/到期可见）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func TestV922RTCardsAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exp := time.Now().Add(2 * time.Hour)
	if _, err := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: "P-RTC", Stage: "s6",
		Category: "lateral", Target: "10.0.0.0/24", Status: "active", ExpiresAt: &exp,
		MaxImpact: "只读枚举", MaxImpactLevel: "probe", AllowedActions: []string{"run_command"},
		MaxExecutionCount: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: "P-OTHER", Stage: "s6",
		Category: "privesc", Target: "10.0.0.9", Status: "pending_approval"}); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	s.authToken = "tok-rtc"
	s.cfg.AuthToken = "tok-rtc"

	req := httptest.NewRequest("GET", "/api/projects/P-RTC/rt-cards", nil)
	req.SetPathValue("id", "P-RTC")
	req.Header.Set("Authorization", "Bearer tok-rtc")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleRTCards)).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("应 200，实际 %d", w.Code)
	}
	var out []struct {
		ID            string `json:"id"`
		Category      string `json:"category"`
		Status        string `json:"status"`
		AllowedActions []string `json:"allowed_actions"`
		MaxImpactLevel string  `json:"max_impact_level"`
		MaxExec        int     `json:"max_execution_count"`
		Consumed       int     `json:"consumed_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Category != "lateral" || out[0].Status != "active" {
		t.Fatalf("P-RTC 应返回 1 张 active lateral 卡（跨项目隔离），实得 %+v", out)
	}
	// v10.0.0（UI-07）：精确授权字段必须投影到指挥室——白名单/影响级别/配额/消费
	if len(out[0].AllowedActions) != 1 || out[0].AllowedActions[0] != "run_command" {
		t.Fatalf("应投影 allowed_actions 白名单，实得 %+v", out[0].AllowedActions)
	}
	if out[0].MaxImpactLevel != "probe" {
		t.Fatalf("应投影 max_impact_level=probe，实得 %q", out[0].MaxImpactLevel)
	}
	if out[0].MaxExec != 3 || out[0].Consumed != 0 {
		t.Fatalf("应投影配额 3/已消费 0，实得 %d/%d", out[0].MaxExec, out[0].Consumed)
	}
}
