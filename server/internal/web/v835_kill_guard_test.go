package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.5 Bug②（防御纵深）：handleKill 对非 running 项目拒绝——防止 API 直连绕过前端
// 按钮 disabled 守卫。前端已加 :disabled="!projects.isRunning"（第一道）；后端引擎层
// Kill() 已有幂等安全（重复 kill 不 panic），此处补状态机检查为第二道。
func TestV835KillGuard(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// done 项目 → kill 应拒绝
	_ = st.SaveProject(&store.Project{ID: "P-DONE", Status: "done", Target: "https://t.example.edu/"})
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1(), authToken: "tok"}
	s.cfg.AuthToken = "tok"
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/projects/P-DONE/kill", strings.NewReader(`{"reason":"test"}`))
	req.Header.Set("Authorization", "Bearer tok")
	req.SetPathValue("id", "P-DONE")
	s.withAuth(http.HandlerFunc(s.handleKill)).ServeHTTP(w, req)
	if w.Code == 200 {
		t.Fatal("done 项目 kill 应拒绝（非 running 状态）")
	}
	// pending 项目 → kill 也应拒绝
	_ = st.SaveProject(&store.Project{ID: "P-PEND", Status: "pending", Target: "https://t.example.edu/"})
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/projects/P-PEND/kill", strings.NewReader(`{"reason":"test"}`))
	req2.Header.Set("Authorization", "Bearer tok")
	req2.SetPathValue("id", "P-PEND")
	s.withAuth(http.HandlerFunc(s.handleKill)).ServeHTTP(w2, req2)
	if w2.Code == 200 {
		t.Fatal("pending 项目 kill 应拒绝")
	}
}
