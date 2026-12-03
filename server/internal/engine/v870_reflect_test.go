package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestV870ReviewRoundsResetOnRerun v8.7.0 R2：阶段重跑（新一次运行）时 ReviewRounds 重置，
// 旧值并入 Review 留痕——修复 190 个阶段实例永久降级（三振后每次收口都跳过反思）。
func TestV870ReviewRoundsResetOnRerun(t *testing.T) {
	st := &store.StageState{Status: "failed", ReviewRounds: 2, Iterations: 42,
		Review: "旧审查意见", RunStartedAt: "2026-12-01T00:00:00Z"}
	beginStageRun(st)
	if st.ReviewRounds != 0 {
		t.Fatalf("重跑应重置 ReviewRounds，实际 %d", st.ReviewRounds)
	}
	if !strings.Contains(st.Review, "旧审查意见") || !strings.Contains(st.Review, "重跑重置") {
		t.Fatalf("旧审查意见应留痕: %q", st.Review)
	}
	// 同一次运行内重复进入（RunStartedAt 刷新但 Iterations 未变）也重置——runStage 每次调用即新运行。
	// 首启（ReviewRounds=0）不产生留痕噪音。
	st2 := &store.StageState{Status: "pending"}
	beginStageRun(st2)
	if st2.ReviewRounds != 0 || strings.Contains(st2.Review, "重跑重置") {
		t.Fatalf("首启不应有留痕: %q", st2.Review)
	}
}

// TestV870ReflectMaterialBlock 反思门素材块：ruled_out 深度摘要 + 交付物清单在场。
func TestV870ReflectMaterialBlock(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V870-REFL", Name: "反思素材", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/x", VulnClass: "SSRF", Status: "ruled_out",
		ObservedResult: "negative_valid", Depth: "D2", Classes: []string{"SSRF"}})
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s4-清单.md", "# 清单")
	block := o.reflectMaterialBlock(p, "s4")
	if !strings.Contains(block, "ruled_out") || !strings.Contains(block, "D2") || !strings.Contains(block, "SSRF") {
		t.Fatalf("素材块应含 ruled_out 深度摘要: %s", block)
	}
	if !strings.Contains(block, "s4-清单.md") {
		t.Fatalf("素材块应含交付物清单: %s", block)
	}
	if !strings.Contains(block, "反驳") {
		t.Fatalf("素材块应含反驳式审查指令: %s", block[:200])
	}
}

// TestV870ReflectTerminalError v8.7.0 R2：思考耗尽/截断类错误为终态——重试循环应立即退出。
func TestV870ReflectTerminalError(t *testing.T) {
	if !isReflectTerminalError(errString("LLM 空回复（思考耗尽预算：completion=4096 tokens 全部用于 reasoning，正文为空）——上调 aux_max_tokens 或关闭思考模式")) {
		t.Fatalf("思考耗尽应判终态")
	}
	if !isReflectTerminalError(errString("LLM 空回复（finish_reason=length：max_tokens 截断且无正文，completion=4096）——上调 max_tokens")) {
		t.Fatalf("finish_reason=length 应判终态")
	}
	if isReflectTerminalError(errString("context deadline exceeded")) {
		t.Fatalf("网络类错误不应判终态（仍可重试）")
	}
	if isReflectTerminalError(nil) {
		t.Fatalf("nil 不应判终态")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
