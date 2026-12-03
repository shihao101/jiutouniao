package web

import (
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v8.3.1（UI 审计 P0#2/#3）：静态资源缓存与压缩语义——
// ① 入口（/、index.html）保持 no-store；② /assets/* 指纹文件长缓存 immutable；
// ③ Accept-Encoding: gzip 时 /assets 响应带 Content-Encoding: gzip 且体量减小。
func TestV831StaticCacheAndGzip(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "assets"), 0o750)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>entry</html>"), 0o640)
	big := strings.Repeat("a", 4096)
	os.WriteFile(filepath.Join(dir, "assets", "index-abc.js"), []byte(big), 0o640)
	s := &Server{webDir: dir, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	h := s.noCacheHTML(s.gzip(http.FileServer(http.Dir(s.webDir))))

	// ① 入口 no-store
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest("GET", "/", nil))
	if w1.Header().Get("Cache-Control") != "no-store, must-revalidate" {
		t.Fatalf("入口应 no-store，实际 %q", w1.Header().Get("Cache-Control"))
	}
	// ② assets 长缓存
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest("GET", "/assets/index-abc.js", nil))
	if w2.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("assets 应 immutable 长缓存，实际 %q", w2.Header().Get("Cache-Control"))
	}
	// ③ gzip 生效且内容完整可解
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("GET", "/assets/index-abc.js", nil)
	req3.Header.Set("Accept-Encoding", "gzip") // httptest 不自动设
	h.ServeHTTP(w3, req3)
	if w3.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("assets 应 gzip 压缩，实际 %q", w3.Header().Get("Content-Encoding"))
	}
	gr, _ := gzip.NewReader(w3.Body)
	body := make([]byte, 8192)
	n, _ := gr.Read(body)
	if string(body[:n]) != big {
		t.Fatalf("解压后内容应完整: n=%d", n)
	}
	// ④ 不支持 gzip 的客户端原样返回
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, httptest.NewRequest("GET", "/assets/index-abc.js", nil))
	if w4.Header().Get("Content-Encoding") != "" || w4.Body.Len() != 4096 {
		t.Fatalf("无 Accept-Encoding 应原样: enc=%q len=%d", w4.Header().Get("Content-Encoding"), w4.Body.Len())
	}
}
