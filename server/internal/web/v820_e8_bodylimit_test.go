package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v8.2.0 E8（三视角审计·工程 D2）：请求体上限——公开路径（登录/验证码）同样无限制时
// 大 body 可内存放大；LimitBody 中间件全局 8MB。
func TestV820E8BodyLimit(t *testing.T) {
	s := &Server{}
	h := s.LimitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := ioCopyDiscard(r.Body)
		w.WriteHeader(200)
		w.Write([]byte("got"))
		_ = n
	}))
	// 9MB body → 413
	big := strings.Repeat("x", 9<<20)
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader(big))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 413 {
		t.Fatalf("超限 body 应 413，实际 %d", rec.Code)
	}
	// 1MB body → 200
	small := strings.Repeat("x", 1<<20)
	req2 := httptest.NewRequest("POST", "/api/login", strings.NewReader(small))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("限内 body 应 200，实际 %d", rec2.Code)
	}
}

// ioCopyDiscard 供测试消费 body（模拟 handler 解码）。
func ioCopyDiscard(r interface{ Read([]byte) (int, error) }) (int64, error) {
	buf := make([]byte, 64<<10)
	var total int64
	for {
		n, err := r.Read(buf)
		total += int64(n)
		if err != nil {
			return total, nil
		}
	}
}
