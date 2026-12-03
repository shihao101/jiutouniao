package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// errAuxClient v8.3.1 F3 契约测试用：始终返回「思考耗尽预算」确定性错误（F1 后 fail-fast 秒回）。
type errAuxClient struct{ calls int }

func (c *errAuxClient) Chat(ctx context.Context, model string, messages []llm.Message, tools []llm.ToolDef, temperature float32, maxTokens int) (llm.Message, llm.Usage, error) {
	c.calls++
	return llm.Message{}, llm.Usage{}, errors.New("LLM 空回复（思考耗尽预算：completion=4096 tokens 全部用于 reasoning，正文为空）——上调 aux_max_tokens 或关闭思考模式")
}

// v8.3.1 F3（三视角·通用/实战）：aux 失败快速降级契约——红蓝对抗环在 aux 确定性失败时
// ①快速返回（fail-fast 后无重试风暴）；②非阻塞留痕（时间线）；③流水线继续。
func TestV831AuxFailFastDegrades(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-F3", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	ec := &errAuxClient{}
	o.clients = map[string]llm.Client{"err": ec} // 注册 err 档模型
	p.ModelID = "err"
	_ = st.SaveProject(p)

	start := time.Now()
	note, file := o.redBlueAssumptionLoop(context.Background(), p, "s3")
	elapsed := time.Since(start)
	if note != "" || file != "" {
		t.Fatalf("aux 失败应降级为空产出，实际 note=%q file=%q", note, file)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("fail-fast 后应秒级返回（无重试风暴），实际 %v", elapsed)
	}
	if ec.calls != 1 {
		t.Fatalf("确定性错误应只调用 1 次（fail-fast），实际 %d 次", ec.calls)
	}
	tl, _ := st.ListTimeline(p.ID)
	found := false
	for _, e := range tl {
		if strings.Contains(e.Detail, "非阻塞") {
			found = true
		}
	}
	if !found {
		t.Fatal("失败必须时间线留痕（非阻塞语义可观测）")
	}
}
