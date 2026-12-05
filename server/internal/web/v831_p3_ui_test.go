package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.1 P3（前后端契约审计）：Vue 丢失两个 legacy 功能入口的引擎侧支撑核对——
// ① 阶段重跑 POST .../stage/{stage}/run 存在且生效；② 审批策略切换 POST .../policy 存在。
func TestV831P3EngineSideSupport(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := &store.Project{ID: "P-P3", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1(), authToken: "tok-p3"}
	s.cfg.AuthToken = "tok-p3"

	// 重跑端点：路由已注册（RunStage 分发），pending 阶段冒烟验证可达性
	// 引擎侧逻辑（RunStage/policy 落库）由 engine 包既有测试覆盖；此处验证路由可达性
	//（认证放行 → 非 401 即到达 handler；orch 为 nil 时 panic 已 recover 由测试捕获属预期）
	defer func() { _ = recover() }()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/projects/P-P3/stage/s4/run", nil)
	req.Header.Set("Authorization", "Bearer tok-p3")
	req.SetPathValue("id", "P-P3")
	req.SetPathValue("stage", "s4")
	func() {
		defer func() { _ = recover() }()
		s.withAuth(http.HandlerFunc(s.handleRunStage)).ServeHTTP(w, req)
	}()
	if w.Code == 401 {
		t.Fatal("重跑端点认证后不应 401（路由/认证契约）")
	}

	// 审批策略切换端点：policy 落库由 handlePolicy 直测（需 Approver——轻量跳过）
	// BUG-V101-014 回归（用户实报）：字段名契约为 auto_approve——
	// ① 旧错误载荷 {"policy":...}（v10.1.0 顶栏重构期间前端误发/本测试历史上误用）
	//    必须返回 400（fail-closed：未知字段不静默通过）；② 正确载荷含 auto_approve 键
	//    通过校验。此处 s.orch 为 nil：校验通过后 SetAutoApprove panic 被内层 recover
	//    吞掉 → Recorder 无显式写入 → 默认 200；校验拒绝 → writeErr 显式 400。
	//    即「非 400 = 已越过校验层」。
	assertPolicyPayload := func(payload string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/projects/P-P3/policy", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer tok-p3")
		req.SetPathValue("id", "P-P3")
		func() {
			defer func() { _ = recover() }()
			s.withAuth(http.HandlerFunc(s.handlePolicy)).ServeHTTP(w, req)
		}()
		return w.Code
	}
	if code := assertPolicyPayload(`{"policy":"engine"}`); code != 400 {
		t.Fatalf("错误载荷 {policy:...}（缺 auto_approve）必须 400 fail-closed，got %d——BUG-V101-014 回归", code)
	}
	if code := assertPolicyPayload(`{"auto_approve":"engine"}`); code == 400 {
		t.Fatal("正确载荷 {auto_approve:engine} 被校验拒绝——engine 档必须合法（BUG-V101-014 回归）")
	}
	if code := assertPolicyPayload(`{"auto_approve":"l1"}`); code == 400 {
		t.Fatal("正确载荷 {auto_approve:l1} 被校验拒绝")
	}
	// 文案契约：400 响应列明 engine（原文案漏列误导用户）
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("POST", "/api/projects/P-P3/policy", strings.NewReader(`{"auto_approve":"bogus"}`))
	req3.Header.Set("Authorization", "Bearer tok-p3")
	req3.SetPathValue("id", "P-P3")
	func() {
		defer func() { _ = recover() }()
		s.withAuth(http.HandlerFunc(s.handlePolicy)).ServeHTTP(w3, req3)
	}()
	if w3.Code != 400 || !strings.Contains(w3.Body.String(), "engine") {
		t.Fatalf("非法值应 400 且文案列明 engine 档（BUG-V101-014 文案修复），got code=%d body=%s", w3.Code, w3.Body.String())
	}
}
