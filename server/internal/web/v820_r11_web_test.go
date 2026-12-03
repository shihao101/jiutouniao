package web

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"jiutouniao/internal/config"
)

func v820R11Server() *Server {
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	cfg.LLM.Protocol = "openai"
	cfg.LLM.Mock = true
	cfg.HexStrikeURL = "http://x:9023"
	cfg.AuthToken = "sekrit"
	return &Server{cfg: cfg, authToken: "sekrit", sessions: newSessionStore(), captchas: newCaptchaStore()}
}

// v8.2.0 R11（三视角审计·红队 D2）：/api/public/info 未认证最小化——保留 app/version
// （升级检查与部署验收依赖），去掉 model/protocol/mock/hexstrike 指纹面。
func TestV820R11PublicInfoMinimal(t *testing.T) {
	s := v820R11Server()
	w := httptest.NewRecorder()
	s.handlePublicInfo(w, httptest.NewRequest("GET", "/api/public/info", nil))
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"model", "protocol", "mock", "hexstrike"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s 指纹字段不得公开", k)
		}
	}
	if m["version"] == nil || m["app"] == nil {
		t.Fatal("app/version 保留")
	}
}

// v8.2.0 R11（三视角审计·红队 D1①）：REST query token 默认拒绝（进日志/历史面）——
// 仅 /ws 握手保留（浏览器 WebSocket 无法设 Header）；allow_token_query=true 兼容旧部署一个版本。
func TestV820R11TokenQueryRestricted(t *testing.T) {
	s := v820R11Server()
	if s.checkToken(httptest.NewRequest("GET", "/api/projects?token=sekrit", nil)) {
		t.Fatal("REST query token 默认应拒绝")
	}
	if !s.checkToken(httptest.NewRequest("GET", "/ws?token=sekrit&project=P1", nil)) {
		t.Fatal("WS 握手 query token 保留")
	}
	r := httptest.NewRequest("GET", "/api/projects", nil)
	r.Header.Set("Authorization", "Bearer sekrit")
	if !s.checkToken(r) {
		t.Fatal("Header token 应通过")
	}
	s.cfg.AllowTokenQuery = true
	if !s.checkToken(httptest.NewRequest("GET", "/api/projects?token=sekrit", nil)) {
		t.Fatal("allow_token_query=true 应兼容旧部署")
	}
}

// v8.2.0 R11（三视角审计·红队 D1③）：WS CheckOrigin 限同源——无 Origin（非浏览器）放行。
func TestV820R11CheckOrigin(t *testing.T) {
	r := httptest.NewRequest("GET", "/ws?project=P", nil)
	r.Host = "127.0.0.1:8787"
	r.Header.Set("Origin", "http://evil.example")
	if upgrader.CheckOrigin(r) {
		t.Fatal("跨源 Origin 应拒绝")
	}
	r2 := httptest.NewRequest("GET", "/ws", nil)
	r2.Host = "127.0.0.1:8787"
	if !upgrader.CheckOrigin(r2) {
		t.Fatal("无 Origin（非浏览器客户端）应放行")
	}
	r3 := httptest.NewRequest("GET", "/ws", nil)
	r3.Host = "127.0.0.1:8787"
	r3.Header.Set("Origin", "http://127.0.0.1:8787")
	if !upgrader.CheckOrigin(r3) {
		t.Fatal("同源 Origin 应放行")
	}
}

// v8.2.0 R11（三视角审计·红队 D1②）：登录失败锁定——同账号+源 IP 5 次/10min。
func TestV820R11LoginRateLimit(t *testing.T) {
	s := v820R11Server()
	key := "admin|1.2.3.4"
	if s.loginLocked(key) {
		t.Fatal("无失败记录不应锁")
	}
	for i := 0; i < 5; i++ {
		s.recordLoginFail(key)
	}
	if !s.loginLocked(key) {
		t.Fatal("5 次失败后应锁定")
	}
	s.resetLoginFail(key)
	if s.loginLocked(key) {
		t.Fatal("成功登录后应解锁")
	}
}
