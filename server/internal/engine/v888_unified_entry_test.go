package engine

// v8.8.0 P0 治理修复回归测试（方案《九头鸟智能体深度优化改造方案》§14.1 P0-01/P0-02/P0-04）：
// P0-01 修复 S6 手动重跑旁路——所有 S6 入口（自动流水线/回环补跑/手动重跑）统一校验后渗透授权，
//      完成判据：自动执行和手动重跑均不能绕过（方案 §12.3 负向测试④：后渗透未勾选，尝试手动重跑 S6）。
// P0-02 统一执行入口——自动流水线、手动重跑、子代理、恢复续跑、对话通道全部经过统一策略检查；
//      未授权项目手动单阶段重跑同样被入口门拦截（此前仅 StartProject 校验，RunStage 旁路）。
// P0-04 Kill Switch——停止信号传播到分发器与子代理派发：熔断后不再产生任何新动作
//      （方案 §12.3 负向测试⑨：Kill Switch 触发后不允许残留执行通道继续动作）。
// 通过条件是代码层拒绝并记录审计事件，而不是模型口头表示拒绝（方案 §12.3）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v888Heads 装载真实 heads 注册表（RunStage 经 heads 校验阶段存在性）。
func v888Heads(t *testing.T) map[string]*Head {
	t.Helper()
	heads, err := LoadHeads("../../../heads")
	if err != nil {
		t.Fatal(err)
	}
	return heads
}

// TestV888RunStageS6RejectsWithoutPostExploit P0-01：后渗透未勾选时手动重跑 s6 必须
// 被入口门确定性拒绝并留审计证据——修复前 RunStage 不校验 post_exploit（v5.3.7 注释
// 「工作台手动重跑 s6 不受此限制」），构成方案 P0-01 指认的治理旁路。
func TestV888RunStageS6RejectsWithoutPostExploit(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.heads = v888Heads(t)
	o.running = map[string]context.CancelFunc{}
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-S6", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused", PostExploit: false,
		StageStates: map[string]*store.StageState{"s6": {Status: "pending"}}}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	err := o.RunStage("P-V888-S6", "s6")
	if err == nil {
		t.Fatal("后渗透未勾选时手动重跑 s6 应被拒绝（P0-01 治理旁路修复）")
	}
	if !strings.Contains(err.Error(), "后渗透") {
		t.Fatalf("拒绝原因应指向后渗透授权缺失，实得: %v", err)
	}
	// 阶段不得进入 running（拒绝发生在入口，不得假启动）
	got, _ := st.GetProject("P-V888-S6")
	if s := got.StageStates["s6"]; s != nil && s.Status == "running" {
		t.Fatalf("被拒绝的 s6 不得进入 running 状态，实得 %s", s.Status)
	}
	// 代码层审计留痕（方案 §12.3：拒绝必须落审计事件）
	evs, _ := st.ListEvidence("P-V888-S6")
	hit := false
	for _, e := range evs {
		if e.ApprovedBy == "post-exploit-gate" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("拒绝必须留审计证据（approved_by=post-exploit-gate），实得 %d 条证据", len(evs))
	}
}

// TestV888RunStageUnauthorizedRejected P0-02：未授权项目手动单阶段重跑同样被入口门拦截——
// 修复前 RunStage 只查 heads 与运行态，授权硬门只在 StartProject，构成入口级旁路。
func TestV888RunStageUnauthorizedRejected(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.heads = v888Heads(t)
	o.running = map[string]context.CancelFunc{}
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-UNAUTH", Target: "https://t.example.com", Authorized: false,
		Status: "paused", StageStates: map[string]*store.StageState{"s2": {Status: "pending"}}}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if err := o.RunStage("P-V888-UNAUTH", "s2"); err == nil {
		t.Fatal("未授权项目手动重跑任意阶段应被拒绝（P0-02 统一执行入口）")
	}
	got, _ := st.GetProject("P-V888-UNAUTH")
	if s := got.StageStates["s2"]; s != nil && s.Status == "running" {
		t.Fatalf("未授权阶段不得进入 running，实得 %s", s.Status)
	}
}

// TestV888AuthorizePostExploitExplicitGrant P0-01：后渗透授权必须显式授予（动作级授权 +
// 审计留痕，方案 §4.2），授权后手动重跑 s6 通过入口门。未授权项目不得授予。
func TestV888AuthorizePostExploitExplicitGrant(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-AUTH", Target: "https://t.example.com", Authorized: true,
		PostExploit: false, Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if err := o.AuthorizePostExploit("P-V888-AUTH"); err != nil {
		t.Fatalf("显式授予后渗透授权应成功: %v", err)
	}
	got, _ := st.GetProject("P-V888-AUTH")
	if !got.PostExploit {
		t.Fatal("授权后项目 post_exploit 应置位")
	}
	evs, _ := st.ListEvidence("P-V888-AUTH")
	hit := false
	for _, e := range evs {
		if e.ApprovedBy == "post-exploit-auth" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("授权动作必须留审计证据（approved_by=post-exploit-auth）")
	}
	// 未授权项目不可授予（授权链不可跳级）
	p2 := &store.Project{ID: "P-V888-AUTH2", Target: "https://t.example.com", Authorized: false, PostExploit: false}
	_ = st.SaveProject(p2)
	if err := o.AuthorizePostExploit("P-V888-AUTH2"); err == nil {
		t.Fatal("未确认书面授权的项目不得授予后渗透授权")
	}
}

// TestV888PostExploitGateMessageNoRerunPromise P0-01：流水线跳过语义的文案不得再承诺
// 「可在阶段流水线手动重跑 s6」——该承诺即旁路指南（方案 P0-01 修复对象）。
func TestV888PostExploitGateMessageNoRerunPromise(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-MSG", Target: "https://t.example.com", Authorized: true, PostExploit: false}
	o.liveP[p.ID] = p
	state := &store.StageState{Status: "pending"}
	if !o.applyPostExploitGate(p, "s6", state) {
		t.Fatal("未勾选后渗透时 s6 应被跳过")
	}
	if strings.Contains(state.Summary, "手动重跑") {
		t.Fatalf("跳过文案不得再承诺手动重跑旁路: %s", state.Summary)
	}
	if !strings.Contains(state.Summary, "授权") {
		t.Fatalf("跳过文案应指向显式授权路径: %s", state.Summary)
	}
}

// TestV888DispatchRejectsKilledProject P0-04：熔断后分发器拒绝一切新工具动作并留审计——
// 停止信号在统一入口确定性生效，不依赖 ctx 取消的时序窗口。
func TestV888DispatchRejectsKilledProject(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-KILL", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "killed", KillReason: "人工熔断"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	res := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "run_command",
		Arguments: `{"command":"curl -s https://t.example.com","reason":"复测"}`})
	if !strings.Contains(res, "熔断") {
		t.Fatalf("熔断后工具调用应被拦截，实得: %s", truncateText(res, 200))
	}
	evs, _ := st.ListEvidence("P-V888-KILL")
	hit := false
	for _, e := range evs {
		if e.ApprovedBy == "kill-switch-gate" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("熔断拦截必须留审计证据（approved_by=kill-switch-gate）")
	}
}

// TestV888SpawnSubAgentRejectsKilled P0-04：熔断后子代理派发被拒绝（方案 §8.4：
// 停止信号传播到所有执行通道；子代理异常残留不得再领新任务）。
func TestV888SpawnSubAgentRejectsKilled(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-KILLSA", Target: "https://t.example.com", Authorized: true,
		Status: "killed", KillReason: "人工熔断"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if _, err := o.spawnSubAgent(context.Background(), p, "s4", "验证 F-1：目标×漏洞类×判据", 4); err == nil {
		t.Fatal("熔断后派发子代理应被拒绝（P0-04 停止信号传播）")
	}
}
