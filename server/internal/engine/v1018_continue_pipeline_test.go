package engine

import (
	"testing"

	"jiutouniao/internal/store"
)

// BUG-V101-018 修复（full-1 运行实测，用户追问「为什么又停止」）：
// 手动单阶段重跑（RunStage）完成后，若该阶段非最后阶段（还有 pending），项目停在
// paused 且流水线不接续——操作者必须再手动 POST /start。基线/specB2 两次续跑均踩中。
// 修复：RunStage 增加 continue_pipeline 语义——重跑收口 done 且存在 pending 阶段时
// 自动接续流水线（StartProject 的 runPipeline 天然跳过 done/skipped 阶段）；
// 未启用时显式留痕「存在待续阶段、流水线待续跑」。
// 本测试锁定决策函数 shouldContinuePipeline 的三态语义。
func TestV1018ShouldContinuePipeline(t *testing.T) {
	o, _, _ := v1001EngOrch(t)
	mk := func(states map[string]string) *store.Project {
		p := &store.Project{ID: "P-CONT", Status: "paused"}
		p.StageStates = map[string]*store.StageState{}
		for k, v := range states {
			p.StageStates[k] = &store.StageState{Status: v}
		}
		return p
	}

	// ① 重跑阶段 done + 存在 pending → 接续
	p := mk(map[string]string{"s1": "done", "s2": "done", "specB2": "done",
		"specW": "pending", "s5": "pending", "s6": "pending", "s7": "pending", "s8": "pending"})
	if !o.shouldContinuePipeline(p, "specB2") {
		t.Fatal("重跑 done + 有 pending 应接续")
	}

	// ② 全部阶段已收口 → 走自动结项路径，不接续
	p2 := mk(map[string]string{"s1": "done", "s2": "done", "s8": "done"})
	if o.shouldContinuePipeline(p2, "s8") {
		t.Fatal("全部收口应走结项路径而非接续")
	}

	// ③ 重跑阶段未 done（failed/paused）→ 不接续（失败语义保持显式）
	p3 := mk(map[string]string{"s1": "done", "specB2": "failed", "s5": "pending"})
	if o.shouldContinuePipeline(p3, "specB2") {
		t.Fatal("重跑阶段未收口不得接续（失败显式语义）")
	}

	// ④ 无 pending → 不接续
	p4 := mk(map[string]string{"s1": "done", "s2": "done"})
	if o.shouldContinuePipeline(p4, "s1") {
		t.Fatal("无 pending 阶段不应接续")
	}
}
