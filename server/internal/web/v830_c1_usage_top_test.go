package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

func cfgForC1() *config.Config {
	c := &config.Config{}
	c.ApplyDefaultsForTest()
	return c
}

func reqC1(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.SetPathValue("id", "P-C1")
	return r
}

// v8.3.0 C1（提速降本方案）：调用分账「成本大头」视图——阶段×调用种类聚合 Top，
// 认证覆盖（withAuth 全局包裹下本端点同受保护）。
func TestV830C1UsageTop(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows := []store.UsageCallRecord{
		{ProjectID: "P-C1", Kind: "main", Stage: "s4", InTokens: 5000, OutTokens: 1000, At: time.Now()},
		{ProjectID: "P-C1", Kind: "main", Stage: "s4", InTokens: 4000, OutTokens: 800, At: time.Now()},
		{ProjectID: "P-C1", Kind: "reflect", Stage: "s4", InTokens: 500, OutTokens: 100, At: time.Now()},
		{ProjectID: "P-OTHER", Kind: "main", Stage: "s4", InTokens: 999999, OutTokens: 1, At: time.Now()},
	}
	for _, r := range rows {
		if err := st.SaveUsageCall(&r); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	// 未认证 → 401
	w401 := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleUsageTop)).ServeHTTP(w401, reqC1("GET", "/api/projects/P-C1/usage-calls/top"))
	if w401.Code != 401 {
		t.Fatalf("未认证应 401，实际 %d", w401.Code)
	}
	// 认证（API 令牌）
	s.authToken = "tok-c1"
	s.cfg.AuthToken = "tok-c1"
	w := httptest.NewRecorder()
	reqAuth := reqC1("GET", "/api/projects/P-C1/usage-calls/top")
	reqAuth.Header.Set("Authorization", "Bearer tok-c1")
	s.withAuth(http.HandlerFunc(s.handleUsageTop)).ServeHTTP(w, reqAuth)
	if w.Code != 200 {
		t.Fatalf("认证后应 200，实际 %d", w.Code)
	}
	var out struct {
		Rows []struct {
			Key    string `json:"key"`
			Calls  int    `json:"calls"`
			Total  int64  `json:"total_tokens"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Rows) != 2 {
		t.Fatalf("P-C1 应聚合 2 组（main:s4 / reflect:s4），实际 %d", len(out.Rows))
	}
	if out.Rows[0].Key != "s4|main" || out.Rows[0].Calls != 2 || out.Rows[0].Total != 10800 {
		t.Fatalf("Top1 应为 s4|main 10800，实际 %+v", out.Rows[0])
	}
}
