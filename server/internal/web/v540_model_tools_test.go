// v5.4.0 回归测试：模型列举解析三形态 + 鉴权头 + 已存 key 回退（resolveModelCfg）。
package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jiutouniao/internal/crypto"
	"jiutouniao/internal/store"
)

func TestV540FetchProviderModelsDataShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			t.Fatalf("期望 GET /models，实际 %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []any{
			map[string]any{"id": "b-model"}, map[string]any{"id": "a-model"}, map[string]any{"id": "a-model"},
		}})
	}))
	defer srv.Close()
	list, err := fetchProviderModels(context.Background(), "openai", srv.URL, "k1", 5e9)
	if err != nil {
		t.Fatalf("fetchProviderModels: %v", err)
	}
	if len(list) != 2 || list[0] != "a-model" || list[1] != "b-model" {
		t.Fatalf("期望去重排序 [a-model b-model]，实际 %v", list)
	}
}

func TestV540FetchProviderModelsModelsShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{"x", "y", "x"}})
	}))
	defer srv.Close()
	list, err := fetchProviderModels(context.Background(), "openai", srv.URL, "", 5e9)
	if err != nil {
		t.Fatalf("fetchProviderModels: %v", err)
	}
	if len(list) != 2 || list[0] != "x" || list[1] != "y" {
		t.Fatalf("期望去重 [x y]，实际 %v", list)
	}
}

func TestV540FetchProviderModelsAuthHeaders(t *testing.T) {
	gotBearer, gotXKey, gotVer := "", "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBearer = r.Header.Get("Authorization")
		gotXKey = r.Header.Get("x-api-key")
		gotVer = r.Header.Get("anthropic-version")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "m"}}})
	}))
	defer srv.Close()
	// openai：Bearer
	if _, err := fetchProviderModels(context.Background(), "openai", srv.URL, "sk-test", 5e9); err != nil {
		t.Fatal(err)
	}
	if gotBearer != "Bearer sk-test" {
		t.Fatalf("openai 鉴权头缺失: %q", gotBearer)
	}
	// anthropic：x-api-key + version
	if _, err := fetchProviderModels(context.Background(), "anthropic", srv.URL, "ak-test", 5e9); err != nil {
		t.Fatal(err)
	}
	if gotXKey != "ak-test" || gotVer != "2023-06-01" {
		t.Fatalf("anthropic 鉴权头缺失: x-api-key=%q ver=%q", gotXKey, gotVer)
	}
	// 路径：anthropic 非 /v1 结尾 → 追加 /v1/models
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Fatalf("anthropic 期望 /v1/models，实际 %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
	}))
	defer srv2.Close()
	_, _ = fetchProviderModels(context.Background(), "anthropic", srv2.URL, "ak", 5e9)
}

func TestV540ResolveModelCfgStoredKeyFallback(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cryptKey := []byte("0123456789abcdef0123456789abcdef")
	enc, err := crypto.Encrypt(cryptKey, "sk-stored-key")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, cryptKey: cryptKey}
	raw, _ := json.Marshal([]modelCfg{{ID: "m1", Protocol: "openai", BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat", APIKeyEnc: enc}})
	if err := st.SaveSetting("models", raw); err != nil {
		t.Fatal(err)
	}
	// ① id 模式 + 空 key → 回退已存 key
	proto, base, model, key, err := s.resolveModelCfg("m1", "", "", "", "")
	if err != nil {
		t.Fatalf("resolveModelCfg(id): %v", err)
	}
	if proto != "openai" || base != "https://api.deepseek.com/v1" || model != "deepseek-chat" || key != "sk-stored-key" {
		t.Fatalf("id 模式解析错误: proto=%s base=%s model=%s key=%q", proto, base, model, key)
	}
	// ② id 模式 + 表单覆盖字段 → 表单优先
	proto, base, model, key, err = s.resolveModelCfg("m1", "", "https://api.deepseek.com/v2", "deepseek-reasoner", "sk-new-key")
	if err != nil {
		t.Fatalf("resolveModelCfg(override): %v", err)
	}
	if base != "https://api.deepseek.com/v2" || model != "deepseek-reasoner" || key != "sk-new-key" {
		t.Fatalf("表单覆盖解析错误: base=%s model=%s key=%q", base, model, key)
	}
	// ③ 纯表单模式（无 id）
	_, _, _, key, err = s.resolveModelCfg("", "openai", "http://127.0.0.1:11434/v1", "qwen2.5:7b", "")
	if err != nil {
		t.Fatalf("resolveModelCfg(form,空key openai 本地): %v", err)
	}
	if key != "" {
		t.Fatalf("本地无鉴权场景 key 应为空: %q", key)
	}
	// ④ anthropic 空 key 拒绝
	if _, _, _, _, err = s.resolveModelCfg("", "anthropic", "https://api.anthropic.com", "claude-sonnet-4-5", ""); err == nil {
		t.Fatal("anthropic 空 key 应报错")
	}
	// ⑤ base_url 形态校验
	if _, _, _, _, err = s.resolveModelCfg("", "openai", "api.example.com/v1", "m", "k"); err == nil {
		t.Fatal("非 http(s) base_url 应报错")
	}
	// ⑥ 脱敏
	if got := maskKey("HTTP 401: bad key sk-stored-key in log", "sk-stored-key"); strings.Contains(got, "sk-stored-key") {
		t.Fatalf("脱敏失败: %q", got)
	}
}
