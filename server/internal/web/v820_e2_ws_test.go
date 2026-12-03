package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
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
	s := &Server{cfg: cfg, bus: bus, sessions: newSessionStore(), captchas: newCaptchaStore()}
	srv := httptest.NewServer(http.HandlerFunc(s.handleWS))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?project=P-E2"

	before := goroutineCount()
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 订阅后推送一条消息应可达
	bus.Publish("P-E2", "log", map[string]string{"level": "info", "text": "hello"})
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := conn.ReadMessage()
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
