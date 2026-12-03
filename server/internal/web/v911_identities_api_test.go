package web

// v9.1.2 身份台账 Web 只读接口（方案 §5.1：身份台账是数据模型交付——指挥室可见度
// 对齐 facts/loot/subagents/lessons 只读模式；灰盒差分时操作者需看七态标注、失效警示、
// 凭据引用与身份维覆盖登记率）。引擎侧 IdentitySnapshots 单一事实源，本接口零新逻辑。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func TestV911IdentitiesAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: "P-IDN", Stage: "s5",
		Name: "op", Kind: "authenticated", State: "active", Role: "user", CredentialRef: "cred-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: "P-IDN", Stage: "s5",
		Name: "stale", Kind: "authenticated", State: "active", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: "P-OTHER", Stage: "s5",
		Name: "foreign", Kind: "anonymous", State: "active"}); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	s.authToken = "tok-idn"
	s.cfg.AuthToken = "tok-idn"

	req := httptest.NewRequest("GET", "/api/projects/P-IDN/identities", nil)
	req.SetPathValue("id", "P-IDN")
	req.Header.Set("Authorization", "Bearer tok-idn")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleIdentities)).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("应 200，实际 %d", w.Code)
	}
	var out []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		State string `json:"state_label"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("P-IDN 应返回 2 条（跨项目隔离），实得 %d", len(out))
	}
	hasExpired := false
	for _, x := range out {
		if x.Name == "stale" && x.State == "EXPIRED" {
			hasExpired = true
		}
	}
	if !hasExpired {
		t.Fatalf("七态标注应含 EXPIRED（§5.1）: %+v", out)
	}
}
