package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
)

// v8.2.0 E2（三视角审计·工程 A4/D1）：WS 读泵与写超时——range ch 无退出通道使
// 页面刷新泄漏 goroutine（Bus 从不 close channel）；写无 deadline 慢客户端永久阻塞。
// 修复后：done chan 退出 + 写前 SetWriteDeadline + 读泵处理 CloseMessage。
func goroutineCount() int {
	return runtime.NumGoroutine()
}

func TestV820E2WSLifecycle(t *testing.T) {
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	bus := events.NewBus()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// BUG-V101-010：WS 订阅前校验项目存在——本测试项目需真实注册。
	if err := st.SaveProject(&store.Project{ID: "P-E2", Target: "https://t.example.com", Authorized: true}); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, bus: bus, st: st, sessions: newSessionStore(), captchas: newCaptchaStore()}
	srv := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?project=P-E2"

	before := goroutineCount()
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 订阅后推送一条消息应可达。
	// 竞态修复：Dial 返回仅代表握手完成，服务端可能尚未执行 bus.Subscribe——
	// 单次 Publish 在慢环境（CI）会丢消息。改为周期重发直到读到（读到即停）。
	stopPub := make(chan struct{})
	var stopOnce sync.Once
	stopPublishing := func() { stopOnce.Do(func() { close(stopPub) }) }
	defer stopPublishing()
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		bus.Publish("P-E2", "log", map[string]string{"level": "info", "text": "hello"})
		for {
			select {
			case <-stopPub:
				return
			case <-ticker.C:
				bus.Publish("P-E2", "log", map[string]string{"level": "info", "text": "hello"})
			}
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := conn.ReadMessage()
	stopPublishing() // 读到即停——重发 goroutine 不可计入后续 goroutine 基线断言
	if err != nil {
		t.Fatalf("推送应可达: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatal(err)
	}
	// 客户端主动关闭：读泵收到 CloseMessage → done 关闭 → goroutine 退出
	conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(time.Second))
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if goroutineCount() <= before { // 泄漏修复后：连接关闭 → goroutine 退出回基线
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	after := goroutineCount()
	if after > before {
		t.Fatalf("WS 连接关闭后 goroutine 应退出：before=%d after=%d", before, after)
	}
}

// TestV1010WSNonexistentProject404 BUG-V101-010 回归：不存在的 project 订阅请求
// 在升级前 404（防非法 ID 探测/无效订阅泄漏 goroutine）。
func TestV1010WSNonexistentProject404(t *testing.T) {
	cfg := &config.Config{}
	cfg.ApplyDefaultsForTest()
	bus := events.NewBus()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := &Server{cfg: cfg, bus: bus, st: st, sessions: newSessionStore(), captchas: newCaptchaStore()}
	srv := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/ws?project=P-GHOST")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("不存在项目应 404，got %d", resp.StatusCode)
	}
}
