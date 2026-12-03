package web

// v7.4.4 回归：handleStream 三分支端到端（真实 HTTP 请求 → JSON 响应）——
// tail 最新窗口（live+归档联合）/before 加载更早/after 增量，及读侧 emoji 清洗。

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
)

func v744Seed(t *testing.T, n int) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for i := 0; i < n; i++ {
		if _, err := st.AddStream("P-HTTP", &store.StreamRecord{Kind: "log", Text: "entry"}); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{st: st}, st
}

func v744Get(t *testing.T, s *Server, url string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", url, nil)
	req.SetPathValue("id", "P-HTTP") // 直调 handler 不经 mux 路由，需手工注入路径参数
	rec := httptest.NewRecorder()
	s.handleStream(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET %s 应 200，实际 %d: %s", url, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应应为 JSON: %v", err)
	}
	return out
}

func v744Events(out map[string]any) []map[string]any {
	raw, _ := out["events"].([]any)
	evs := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		if m, ok := e.(map[string]any); ok {
			evs = append(evs, m)
		}
	}
	return evs
}

func TestV744HandleStreamHTTP(t *testing.T) {
	s, _ := v744Seed(t, 2100)

	// tail：最新窗口（live 2000 + 归档补齐校验由 store 层覆盖），exhausted=false=有更早
	out := v744Get(t, s, "/api/projects/P-HTTP/stream?tail=2000")
	if got := len(v744Events(out)); got != 2000 {
		t.Fatalf("tail 应 2000 条，实际 %d", got)
	}
	if out["last"].(float64) != 2100 || out["exhausted"].(bool) != false {
		t.Fatalf("tail 应 last=2100 exhausted=false: %v", out)
	}

	// before：加载更早（归档段 1..100）
	out = v744Get(t, s, "/api/projects/P-HTTP/stream?before=101&limit=1000")
	evs := v744Events(out)
	if len(evs) != 100 || evs[0]["seq"].(float64) != 1 || evs[99]["seq"].(float64) != 100 {
		t.Fatalf("before 应升序返回归档段 1..100，实际 n=%d 首=%v 尾=%v", len(evs), evs[0]["seq"], evs[99]["seq"])
	}
	if out["exhausted"].(bool) != true {
		t.Fatalf("before 到头应 exhausted=true")
	}

	// after：增量口径不变
	out = v744Get(t, s, "/api/projects/P-HTTP/stream?after=2050")
	if got := len(v744Events(out)); got != 50 {
		t.Fatalf("after 增量应 50 条，实际 %d", got)
	}

	// 默认（after=0）：live 全量升序
	out = v744Get(t, s, "/api/projects/P-HTTP/stream")
	if got := len(v744Events(out)); got != 2000 {
		t.Fatalf("默认分支应 live 2000 条，实际 %d", got)
	}
}

// 读侧清洗回归：tail/before 分支同样剥离 pictograph emoji（✓ ✗ 保留）。
func TestV744HandleStreamSanitize(t *testing.T) {
	s, st := v744Seed(t, 3)
	_, _ = st.AddStream("P-HTTP", &store.StreamRecord{Kind: "msg", Text: "🧠 思考完成 ✓ 已核验 ✗ 未命中"})
	out := v744Get(t, s, "/api/projects/P-HTTP/stream?tail=10")
	evs := v744Events(out)
	last := evs[len(evs)-1]
	txt, _ := last["text"].(string)
	if txt != events.SanitizeEmoji("🧠 思考完成 ✓ 已核验 ✗ 未命中") || txt == "" {
		t.Fatalf("tail 分支应做读侧清洗: %q", txt)
	}
}
