package llm

import (
	"strings"
	"testing"
)

// v8.3.1 F1（监控某 tokens 耗尽项目实证 P1）：确定性空回复 fail-fast——
// 「思考耗尽预算」（reasoning 吃光 max_tokens）参数不变重试必然复现，
// 原 retryable() 把"空回复"一律判可重试 → aux 调用 5×120s 重试风暴烧 6-10min。
func TestV831DeterministicEmptyNotRetryable(t *testing.T) {
	nonRetryable := []string{
		"LLM 空回复（思考耗尽预算：completion=4096 tokens 全部用于 reasoning，正文为空）——上调 aux_max_tokens 或关闭思考模式",
		"LLM 空回复（finish_reason=length：max_tokens 截断且无正文，completion=4096）——上调 max_tokens",
	}
	for _, msg := range nonRetryable {
		if retryable(errString(msg)) {
			t.Fatalf("确定性空回复不应重试: %s", truncate(msg, 60))
		}
	}
	// 网关空响应（无思考语境的纯"LLM 空回复"）仍可重试（瞬时故障口径不变）
	if !retryable(errString("LLM 空回复")) {
		t.Fatal("纯网关空响应仍应可重试（瞬时故障）")
	}
}

// errString 轻量错误类型（测试用）。
type errString string

func (e errString) Error() string { return string(e) }

var _ = strings.Contains
