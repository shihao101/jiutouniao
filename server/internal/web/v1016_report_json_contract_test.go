package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// BUG-V101-016 回归（用户实报：S8 完成后报告页仍显示「报告尚未生成」）：
// v10.1.0 新版 ReportPage 契约为 JSON {exists, content}（missing 分支本就是该形态，
// 前端 .catch 亦按此契约兜底），但 handleReport 在 report.md **存在**时返回裸
// text/markdown → 统一 api() 层非 JSON 守卫抛错 → UI 永远显示「尚未生成」。
// 修复：存在分支与缺失分支统一 JSON 契约（同 handler 内两分支一致）。
func TestV1016ReportHandlerJSONContract(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pid := "JT-REPTEST01"
	if err := st.SaveProject(&store.Project{ID: pid, Target: "https://t.example.com", Authorized: true}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	cfg.DataDir = dir
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfg, authToken: "tok-rep"}
	s.cfg.AuthToken = "tok-rep"

	call := func() (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/projects/"+pid+"/report", nil)
		req.Header.Set("Authorization", "Bearer tok-rep")
		req.SetPathValue("id", pid)
		s.withAuth(http.HandlerFunc(s.handleReport)).ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}

	// ① 报告不存在：{exists:false}
	code, body := call()
	var j map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &j) != nil {
		t.Fatalf("缺失分支应返回 JSON，got %d %s", code, body[:min(120, len(body))])
	}
	if j["exists"] != false {
		t.Fatalf("缺失分支 exists 应为 false，got %v", j["exists"])
	}

	// ② 报告存在：必须仍为 JSON {exists:true, content:<markdown>}——
	//    回归锚：裸 markdown 响应会令统一 api() 层抛「非 JSON」→ UI 永远「尚未生成」。
	pdir := filepath.Join(dir, pid)
	if err := os.MkdirAll(pdir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "report.md"),
		[]byte("# 渗透测试报告\n\n## 关键数字\n\n发现 3 条\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	code, body = call()
	if code != 200 || json.Unmarshal([]byte(body), &j) != nil {
		t.Fatalf("存在分支必须返回 JSON（BUG-V101-016），got %d %s", code, body[:min(120, len(body))])
	}
	if j["exists"] != true {
		t.Fatalf("存在分支 exists 应为 true，got %v", j["exists"])
	}
	if content, _ := j["content"].(string); !strings.Contains(content, "渗透测试报告") || !strings.Contains(content, "发现 3 条") {
		t.Fatalf("content 应携带完整 markdown 原文，got %d 字节", len(content))
	}
}
