// v5.4.0 模型配置辅助端点：连通性测试 + 服务商模型列表拉取。
// 背景：设置页此前只有保存/删除/设默认——密钥错误、URL 拼错、服务商风控只能等项目运行时
// 调用失败才暴露（实证：DeepSeek 配置长期处于「已保存但从未被验证」状态）。
// 设计约束：
//   - 密钥全程不回显：解密在服务端完成，错误输出统一过脱敏；日志只记 host 与耗时；
//   - 测试是真实 LLM 调用（中性探针，max_tokens=16）而非 TCP/TLS 探测——能抓出
//     401 密钥无效 / 404 模型名错 / 402 欠费 / 400 参数错四类问题；
//   - 已知边界：中性探针测不出渗透语义内容风控（如 DeepSeek Content Exists Risk），
//     测试通过不代表业务内容不被拦——该边界在 Web 结果文案中明示。
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"jiutouniao/internal/crypto"
	"jiutouniao/internal/llm"
)

// modelTestReq 连通性测试入参：id 模式（已保存模型）与表单模式二选一，id 优先。
type modelTestReq struct {
	ID       string `json:"id"`       // 已保存模型 id（设置页模型行按钮）
	Protocol string `json:"protocol"` // 表单直测：openai/anthropic
	BaseURL  string `json:"base_url"` // 表单直测
	Model    string `json:"model"`    // 表单直测
	APIKey   string `json:"api_key"`  // 表单直测的 key；空则回退已存 key（编辑场景）
}

// resolveModelCfg 测试/列举共用：id 优先取已存配置（解密 key），否则用表单字段；
// 表单 key 为空且给了 id（编辑场景）时回退已存 key。model 允许为空（列举场景不需要）。
func (s *Server) resolveModelCfg(id, protocol, baseURL, model, apiKey string) (proto, uri, name, key string, err error) {
	if strings.TrimSpace(id) != "" {
		for _, m := range s.loadModels() {
			if m.ID == id {
				dec, derr := crypto.Decrypt(s.cryptKey, m.APIKeyEnc)
				if derr != nil {
					return "", "", "", "", fmt.Errorf("已存密钥解密失败: %w", derr)
				}
				// 表单字段优先（用户可能改了未保存），空则用已存值
				if strings.TrimSpace(protocol) == "" {
					protocol = m.Protocol
				}
				if strings.TrimSpace(baseURL) == "" {
					baseURL = m.BaseURL
				}
				if strings.TrimSpace(model) == "" {
					model = m.Model
				}
				if strings.TrimSpace(apiKey) == "" {
					apiKey = dec
				}
				break
			}
		}
	}
	protocol = strings.TrimSpace(protocol)
	if protocol == "" {
		protocol = "openai"
	}
	if protocol != "openai" && protocol != "anthropic" {
		return "", "", "", "", fmt.Errorf("protocol 仅支持 openai/anthropic")
	}
	baseURL = strings.TrimSpace(strings.TrimRight(baseURL, "/"))
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		return "", "", "", "", fmt.Errorf("base_url 需为 http(s):// 形态")
	}
	// key 允许为空：本地 Ollama/vLLM 常无鉴权；anthropic 协议必须非空（x-api-key 必带）
	if strings.TrimSpace(apiKey) == "" && protocol == "anthropic" {
		return "", "", "", "", fmt.Errorf("api_key 为空（anthropic 协议必填）")
	}
	return protocol, baseURL, strings.TrimSpace(model), strings.TrimSpace(apiKey), nil
}

// maskKey 错误输出脱敏：防止密钥经服务商回显/日志泄漏。
func maskKey(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "***")
}

// truncStr 本地截断（engine.truncateText 不在 web 包作用域）。
func truncStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// handleModelsTest POST /api/settings/models/test —— 真实 LLM 调用验证模型可用性。
func (s *Server) handleModelsTest(w http.ResponseWriter, r *http.Request) {
	var req modelTestReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	proto, baseURL, model, key, err := s.resolveModelCfg(req.ID, req.Protocol, req.BaseURL, req.Model, req.APIKey)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if model == "" {
		writeErr(w, 400, fmt.Errorf("model（模型名）必填"))
		return
	}
	var cli llm.Client
	if proto == "anthropic" {
		cli = llm.NewAnthropic(baseURL, key)
	} else {
		cli = llm.NewOpenAI(baseURL, key)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msgs := []llm.Message{{Role: "user", Content: "连通性测试：请只回复两个字母 OK，不要输出任何其他内容。"}}
	// 中性探针 + 温度 0 + 96 token 上限：推理型模型（如 glm-5.3-flash）思考也耗 token，
	// 16 会全部花在 reasoning 上导致 content 为空、finish=length（实证）；96 仍属几十 token 级成本（60s 超时容忍慢网关/共享额度排队）
	resp, usage, err := cli.Chat(ctx, model, msgs, nil, 0, 96)
	dur := time.Since(start).Milliseconds()
	res := map[string]any{"duration_ms": dur, "model": model, "total_tokens": usage.TotalTokens}
	u, _ := url.Parse(baseURL)
	if err != nil {
		res["ok"] = false
		res["error"] = truncStr(maskKey(err.Error(), key), 300)
		log.Printf("[settings] 模型连通性测试 %s %s@%s: FAIL（%dms）", proto, model, u.Host, dur)
		writeJSON(w, 200, res) // 测试结果本身是 200，成败看 ok 字段
		return
	}
	reply := strings.TrimSpace(resp.Content)
	// 推理型模型可能把 token 花在思考上（content 空但 completion_tokens>0）——
	// 只要服务端返回了非空 completion 就证明端点/密钥/模型名全部有效，判定成功
	if reply == "" && usage.CompletionTokens <= 0 && len(resp.ToolCalls) == 0 {
		res["ok"] = false
		res["error"] = "服务商返回空回复（可能网关截断或模型不可用）"
		writeJSON(w, 200, res)
		return
	}
	if reply == "" {
		reply = "(模型有输出但未给出文本回复——推理型模型 token 上限内未产出正文；连通性本身正常)"
	}
	res["ok"] = true
	res["reply"] = truncStr(reply, 120)
	log.Printf("[settings] 模型连通性测试 %s %s@%s: OK（%dms, %d tokens）", proto, model, u.Host, dur, usage.TotalTokens)
	writeJSON(w, 200, res)
}

// handleModelsAvailable POST /api/settings/models/available —— 拉取服务商可用模型清单。
// 入参 JSON：id（已存模型）/ protocol / base_url / model / api_key（表单直测，空回退已存 key）；
// api_key 走 body 不进 URL（GET 查询串可能被访问日志/代理日志留存）。
// 动态拉取失败时前端落回内置静态清单——引擎不缓存（每次现拉，避免陈旧清单）。
func (s *Server) handleModelsAvailable(w http.ResponseWriter, r *http.Request) {
	var req modelTestReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	proto, baseURL, _, key, err := s.resolveModelCfg(req.ID, req.Protocol, req.BaseURL, req.Model, req.APIKey)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	list, err := fetchProviderModels(r.Context(), proto, baseURL, key, 15*time.Second)
	if err != nil {
		writeErr(w, 502, fmt.Errorf("拉取模型列表失败: %s", maskKey(err.Error(), key)))
		return
	}
	log.Printf("[settings] 模型列表拉取 %s %s: %d 个", proto, baseURL, len(list))
	writeJSON(w, 200, map[string]any{"ok": true, "models": list})
}

// fetchProviderModels 调服务商的模型列举接口：openai 协议 GET {base}/models（Bearer），
// anthropic 协议 GET {base}/v1/models（x-api-key + anthropic-version）。兼容三种响应形态：
// {data:[{id}]}（OpenAI/Anthropic/DeepSeek）、{models:[...]}（个别网关）、["id",...]。
func fetchProviderModels(ctx context.Context, proto, baseURL, key string, timeout time.Duration) ([]string, error) {
	endpoint := baseURL + "/models"
	if proto == "anthropic" && !strings.HasSuffix(baseURL, "/v1") {
		endpoint = baseURL + "/v1/models"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if proto == "anthropic" {
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncStr(string(raw), 200))
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("响应非 JSON: %w", err)
	}
	ids := map[string]bool{}
	collect := func(v any) {
		switch t := v.(type) {
		case string:
			if t != "" {
				ids[t] = true
			}
		case map[string]any:
			if id, ok := t["id"].(string); ok && id != "" {
				ids[id] = true
			} else if id, ok := t["name"].(string); ok && id != "" {
				ids[id] = true
			}
		}
	}
	switch t := body.(type) {
	case map[string]any:
		if arr, ok := t["data"].([]any); ok {
			for _, it := range arr {
				collect(it)
			}
		}
		if arr, ok := t["models"].([]any); ok {
			for _, it := range arr {
				collect(it)
			}
		}
	case []any:
		for _, it := range t {
			collect(it)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("响应中未解析到模型 id（服务商可能不支持列举接口，请手填模型名）")
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) > 500 {
		out = out[:500]
	}
	return out, nil
}
