package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v8.2.0 E5（三视角审计·工程 B1/B2）：Anthropic 路径对齐 OpenAI 侧两处已修模式——
// ① ReadAll 错误如实上抛（原吞错把半截数据送解析，超时伪装成解析失败）；
// ② thinking 耗尽预算（Content 空+ToolCalls 空+Thinking 非空）响亮报错防空转烧轮次；
// ③ OpenAI 侧 finish_reason=length 空正文诊断。
func TestV820E5AnthropicReadError(t *testing.T) {
	c := NewAnthropicWithOptions("REPLACE_URL", "k", Options{ResponseMaxBytes: 1 << 20, RequestTimeoutSec: 10, MaxRetries: 0})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Content-Length 声明长于实际 body → 客户端 ReadAll 返回 unexpected EOF（中途断连形态）
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte(`{"content":[{"type":"text","te`))
	}))
	defer srv.Close()
	c.(*anthropicClient).baseURL = srv.URL
	_, _, err := c.Chat(context.Background(), "m", []Message{{Role: "user", Content: "hi"}}, nil, 0, 0)
	if err == nil || !strings.Contains(err.Error(), "响应读取失败") {
		t.Fatalf("ReadAll 错误应如实上抛: %v", err)
	}
}

func TestV820E5AnthropicThinkingExhausted(t *testing.T) {
	c := NewAnthropicWithOptions("REPLACE_URL", "k", Options{ResponseMaxBytes: 1 << 20, RequestTimeoutSec: 10, MaxRetries: 0})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"model":"m","stop_reason":"max_tokens","content":[{"type":"thinking","thinking":"很长很长的思考","signature":"sig"}],"usage":{"input_tokens":10,"output_tokens":4096}}`))
	}))
	defer srv.Close()
	c.(*anthropicClient).baseURL = srv.URL
	_, _, err := c.Chat(context.Background(), "m", []Message{{Role: "user", Content: "hi"}}, nil, 0, 0)
	if err == nil || !strings.Contains(err.Error(), "思考耗尽预算") {
		t.Fatalf("thinking 耗尽预算应响亮报错: %v", err)
	}
}
