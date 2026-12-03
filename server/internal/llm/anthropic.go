package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// anthropicClient Anthropic Messages API 协议客户端（兼容 Claude 官方与各类 Anthropic 协议网关）。
//
// 协议要点：
//   - system 独立于 messages，放顶层 system 字段
//   - 工具定义: {name, description, input_schema}；模型发起工具调用为 content 块 {type:"tool_use",id,name,input}
//   - 工具结果以 user 消息回传: {type:"tool_result", tool_use_id, content}
//   - max_tokens 必填；鉴权头 x-api-key + anthropic-version
//   - extended thinking：响应中的 thinking/redacted_thinking 块被捕获进 Message.ThinkingBlocks，
//     下一轮按原顺序带签名回传（Anthropic 400 合约：missing thinking block with signature）。
//     注意：当前客户端不主动开启 thinking 参数；若未来启用需同时满足 temperature=1 等约束
type anthropicClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
	opts    Options
	spec    retrySpec
}

// NewAnthropic 兼容入口：默认参数（v6.0.1 P1 参数化后的默认值，与 OpenAI 客户端同一口径）。
func NewAnthropic(baseURL, apiKey string) Client {
	return NewAnthropicWithOptions(baseURL, apiKey, DefaultOptions())
}

// NewAnthropicWithOptions 参数化构造（v6.0.1 P1）：超时/重试/响应上限从 Options 注入，
// 替换原 900s/890s 硬编码（实证网关静默时主循环冻结 15 分钟）。
func NewAnthropicWithOptions(baseURL, apiKey string, o Options) Client {
	o = o.withDefaults()
	timeout := time.Duration(o.RequestTimeoutSec) * time.Second
	return &anthropicClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		http:    &http.Client{Timeout: timeout, Transport: newHTTPTransport(timeout)},
		opts:    o,
		spec:    newRetrySpec(o),
	}
}

// ---------- Anthropic 线上格式 ----------

type aBlock struct {
	Type string `json:"type"` // text / tool_use / tool_result
	Text string `json:"text,omitempty"`

	// tool_use
	ID    string         `json:"id,omitempty"`
	Name  string         `json:"name,omitempty"`
	Input map[string]any `json:"input,omitempty"`

	// tool_result
	ToolUseID string `json:"tool_use_id,omitempty"`
	Content   string `json:"content,omitempty"`

	// thinking / redacted_thinking（extended thinking 合约：历史块必须原样回传）
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
	Data      string `json:"data,omitempty"` // redacted_thinking 加密载荷
}

type aMessage struct {
	Role    string   `json:"role"` // user / assistant
	Content []aBlock `json:"content"`
}

type aToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	// v7.5.0（B1）：末位工具定义的前缀缓存标记（Options.CacheControl=true 时追加在最后一个工具上）
	CacheControl *aCacheControl `json:"cache_control,omitempty"`
}

type aReq struct {
	Model       string     `json:"model"`
	MaxTokens   int        `json:"max_tokens"`
	Temperature float32    `json:"temperature,omitempty"`
	System      any        `json:"system,omitempty"` // string 或 []cacheBlock（B1 缓存标记时为块数组）
	Messages    []aMessage `json:"messages"`
	Tools       []aToolDef `json:"tools,omitempty"`
}

// aCacheControl / aSystemTextBlock v7.5.0（B1 前缀缓存标记）：
// system 以块数组下发并在末块标 cache_control:ephemeral，末位工具定义同标——
// 前缀（system+tools）跨轮逐字节稳定即可命中供应商缓存（读价约为全价 1 折）。
// 仅在 Options.CacheControl=true 时启用（网关探测确认后开启，严格网关回 4xx 即关闭）。
type aCacheControl struct {
	Type string `json:"type"`
}

type aSystemTextBlock struct {
	Type         string         `json:"type"`
	Text         string         `json:"text"`
	CacheControl *aCacheControl `json:"cache_control,omitempty"`
}

type aResp struct {
	Model      string   `json:"model"` // 网关实际服务的模型标识（v6.0.1 P7 漂移检测数据源）
	Content    []aBlock `json:"content"`
	StopReason string   `json:"stop_reason"` // end_turn / tool_use / max_tokens
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
		// v7.5.0（A4）：前缀缓存用量（读=命中折扣计费，写=首次标记加成计费），未回报时为 0
		CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// toWireAnthropic 业务消息 → Anthropic 格式：
// system 抽离；连续 tool 消息合并为一条带 tool_result 块的 user 消息。
func toWireAnthropic(msgs []Message) (system string, out []aMessage) {
	var sb strings.Builder
	flushToolResults := func(results []aBlock) {
		if len(results) > 0 {
			out = append(out, aMessage{Role: "user", Content: results})
			results = nil
		}
	}
	var pending []aBlock
	for _, m := range msgs {
		switch m.Role {
		case "system":
			if sb.Len() > 0 {
				sb.WriteString("\n\n")
			}
			sb.WriteString(m.Content)
		case "user":
			flushToolResults(pending)
			pending = nil
			out = append(out, aMessage{Role: "user", Content: []aBlock{{Type: "text", Text: m.Content}}})
		case "assistant":
			flushToolResults(pending)
			pending = nil
			am := aMessage{Role: "assistant"}
			// extended thinking 合约：thinking 块必须在 assistant content 序列最前，按原顺序带签名回传
			for _, tb := range m.ThinkingBlocks {
				am.Content = append(am.Content, aBlock{Type: tb.Type, Thinking: tb.Thinking, Signature: tb.Signature, Data: tb.Data})
			}
			if strings.TrimSpace(m.Content) != "" {
				am.Content = append(am.Content, aBlock{Type: "text", Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				input := map[string]any{}
				_ = json.Unmarshal([]byte(tc.Arguments), &input)
				am.Content = append(am.Content, aBlock{Type: "tool_use", ID: tc.ID, Name: tc.Name, Input: input})
			}
			out = append(out, am)
		case "tool":
			pending = append(pending, aBlock{Type: "tool_result", ToolUseID: m.ToolCallID, Content: m.Content})
		}
	}
	flushToolResults(pending)
	return sb.String(), out
}

func (c *anthropicClient) Chat(ctx context.Context, model string, messages []Message, tools []ToolDef, temperature float32, maxTokens int) (Message, Usage, error) {
	system, msgs := toWireAnthropic(messages)
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	req := aReq{Model: model, MaxTokens: maxTokens, Temperature: temperature, System: system, Messages: msgs}
	for _, t := range tools {
		req.Tools = append(req.Tools, aToolDef{Name: t.Name, Description: t.Description, InputSchema: t.Parameters})
	}
	// v7.5.0（B1）：前缀缓存标记——system 以块数组下发（末块 ephemeral），末位工具定义同标。
	// 前缀稳定性由引擎侧保证（system/toolDefs 每轮逐字节恒定），命中量经 A4 分账回传。
	if c.opts.CacheControl {
		if len(req.Tools) > 0 {
			req.Tools[len(req.Tools)-1].CacheControl = &aCacheControl{Type: "ephemeral"}
		}
		if len(system) > 2048 { // 过短前缀打标无收益，保持 string 形态
			req.System = []aSystemTextBlock{{Type: "text", Text: system, CacheControl: &aCacheControl{Type: "ephemeral"}}}
		}
	}
	body, _ := json.Marshal(req)
	return withRetry(ctx, c.spec, func(attemptCtx context.Context) (Message, Usage, error) {
		return c.chatOnce(attemptCtx, body)
	})
}

func (c *anthropicClient) chatOnce(ctx context.Context, body []byte) (Message, Usage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return Message{}, Usage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", c.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, err := c.http.Do(req)
	if err != nil {
		return Message{}, Usage{}, fmt.Errorf("LLM 请求失败: %w", err)
	}
	defer resp.Body.Close()
	// v8.2.0 E5（三视角审计·工程 B1）：ReadAll 错误如实上抛——原吞错把半截数据送解析，
	// 超时被伪装成"响应解析失败"（对齐 OpenAI 侧 v6.0.1 P1 修复）
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, c.opts.withDefaults().ResponseMaxBytes))
	if rerr != nil {
		return Message{}, Usage{}, fmt.Errorf("LLM 响应读取失败: %w", rerr)
	}
	if resp.StatusCode >= 300 {
		return Message{}, Usage{}, fmt.Errorf("LLM 返回 %d: %s", resp.StatusCode, truncate(string(raw), 512))
	}
	var ar aResp
	if err := json.Unmarshal(raw, &ar); err != nil {
		return Message{}, Usage{}, fmt.Errorf("LLM 响应解析失败: %w", err)
	}
	if ar.Error != nil {
		return Message{}, Usage{}, fmt.Errorf("LLM 错误: %s", ar.Error.Message)
	}
	m := Message{Role: "assistant"}
	for _, b := range ar.Content {
		switch b.Type {
		case "text":
			if m.Content != "" {
				m.Content += "\n"
			}
			m.Content += b.Text
		case "tool_use":
			args, _ := json.Marshal(b.Input)
			m.ToolCalls = append(m.ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Arguments: string(args)})
		case "thinking", "redacted_thinking":
			// 扩展思维块：完整捕获（含签名/加密载荷），供下一轮回传（Anthropic 合约）
			m.ThinkingBlocks = append(m.ThinkingBlocks, ThinkingBlock{Type: b.Type, Thinking: b.Thinking, Signature: b.Signature, Data: b.Data})
		}
	}
	u := Usage{PromptTokens: ar.Usage.InputTokens, CompletionTokens: ar.Usage.OutputTokens,
		CacheReadTokens: ar.Usage.CacheReadInputTokens, CacheWriteTokens: ar.Usage.CacheCreationInputTokens,
		ProviderModel: ar.Model}
	u.TotalTokens = u.PromptTokens + u.CompletionTokens
	// v8.2.0 E5（三视角审计·工程 B2）：thinking 耗尽预算防护——Content 空+ToolCalls 空+
	// Thinking 非空时旧实现静默返回空正文，下游把空串当「零结论」空转烧轮次（与实测
	// 27 次空转事故同构）；对齐 OpenAI 侧 v7.5.2 修复，响亮报错走重试/保守路径。
	if m.Content == "" && len(m.ToolCalls) == 0 && len(m.ThinkingBlocks) > 0 {
		return Message{}, u, fmt.Errorf("LLM 空回复（思考耗尽预算：completion=%d tokens 全部用于 thinking，正文为空）——上调 aux_max_tokens 或关闭思考模式", u.CompletionTokens)
	}
	if len(ar.Content) == 0 {
		return Message{}, Usage{}, fmt.Errorf("LLM 空回复（stop_reason=%s）", ar.StopReason)
	}
	return m, u, nil
}
