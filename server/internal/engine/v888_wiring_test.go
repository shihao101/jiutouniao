package engine

// v8.8.0 P0-07 阶段接线回归测试（方案《九头鸟智能体深度优化改造方案》§14.1 P0-07/§十二）：
// 阶段、交付物与状态转移的自动验证——不允许阶段假完成（方案 §12.2 阶段接线完整率 100%）：
//   1. 阶段注册表接线：s1—s8 + 主控头 + 四专项完整、顺序正确、专项按启用插入（§三 归并表）；
//   2. 交付物契约接线：s8 report.md 根目录契约（根/错位归位/缺失拦截三路径，v6.9.0 S8-①）；
//   3. 状态转移接线：终态集合判定（自动结项前提）、运行态互斥、skipped 不因回环重开；
//   4. 阶段假完成负向：s8 无报告不得通过契约（complete_stage 与代收口两路径共用守卫）。

import (
	"context"
	"os"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestV888HeadsRegistryWiring 阶段注册表接线：八阶段+主控+四专项全量在册、kind/顺序正确。
func TestV888HeadsRegistryWiring(t *testing.T) {
	heads, err := LoadHeads("../../../heads")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "specA", "specB1", "specB2", "specW"} {
		h, ok := heads[id]
		if !ok {
			t.Fatalf("阶段 %s 应在注册表（方案 §三 八阶段保留）", id)
		}
		if h.Kind != "stage" && h.Kind != "spec" {
			t.Fatalf("%s kind 应为 stage/spec，实得 %s", id, h.Kind)
		}
		if strings.TrimSpace(h.Body) == "" {
			t.Fatalf("%s 阶段头正文不得为空", id)
		}
		// v10.1.2（提示词/Skills 精简）：统一收口锚从各阶段头集中到 loop-core「阶段收口」
		// 单一来源（scripts/verify_prompt_skill_refactor.py 同契约）——阶段头只做目标/任务/
		// 交付自述，不再自带收口锚节；收口语义断言移至下方 loop-core 检查。
		if h.Kind == "stage" && strings.Contains(h.Body, "统一收口锚") {
			t.Fatalf("%s 阶段头不应再自带统一收口锚（v10.1.2 已集中到 loop-core 阶段收口）", id)
		}
	}
	if m, ok := heads["main"]; !ok || m.Kind != "main" {
		t.Fatal("主控头应在册（kind=main）")
	}
	// v10.1.2 统一收口锚单一来源：收口三语义（输入承接/不适用与阻断处理/收口条件）由
	// loop-core「阶段收口」节集中承载，各阶段头不再重复。
	core, err := os.ReadFile("../../../prompts/loop-core.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, kw := range []string{"## 阶段收口", "complete_stage", "不适用"} {
		if !strings.Contains(string(core), kw) {
			t.Fatalf("loop-core 缺统一收口语义 %q（v10.1.2 单一来源契约）", kw)
		}
	}
	// 顺序接线：s1<s2<s3<s4 < 专项 < s5<s6<s7<s8（assignOrder 固定流水线序）
	order := []string{"s1", "s2", "s3", "s4", "specA", "specB1", "specB2", "specW", "s5", "s6", "s7", "s8"}
	for i := 1; i < len(order); i++ {
		if heads[order[i-1]].Order >= heads[order[i]].Order {
			t.Fatalf("流水线顺序错位：%s(%d) 应先于 %s(%d)", order[i-1], heads[order[i-1]].Order, order[i], heads[order[i]].Order)
		}
	}
	// 专项按启用插入（方案 §十一：专项路由由目标类型决定——Pipeline 只插启用项）
	h := heads
	full := Pipeline(h, []string{"A", "W"})
	fullSet := map[string]bool{}
	for _, id := range full {
		fullSet[id] = true
	}
	if !fullSet["specA"] || !fullSet["specW"] || fullSet["specB1"] {
		t.Fatalf("Pipeline 应只插启用专项 A/W: %v", full)
	}
	base := Pipeline(h, nil)
	if len(base) != 8 {
		t.Fatalf("无专项流水线应为 s1—s8 八阶段，实得 %v", base)
	}
}

// TestV888ReportContractWiring 交付物契约接线：s8 report.md 三路径（根目录通过/
// deliverables 错位归位/缺失拦截），complete_stage 与代收口共用守卫。
func TestV888ReportContractWiring(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-RC", Target: "https://t.example.com", Authorized: true}
	_ = o.store.SaveProject(p)
	o.liveP[p.ID] = p
	// 缺失 → 拦截（阶段假完成被门挡下）
	if ok, msg := o.ensureReportContract(p, "s8"); ok {
		t.Fatal("无 report.md 不得通过 s8 契约（不允许阶段假完成）")
	} else if !strings.Contains(msg, "report.md") {
		t.Fatalf("拦截文案应指向 report.md 契约: %s", msg)
	}
	// 错位 deliverables/ → 自动归位后通过
	if _, err := o.exec.WriteFile(p.ID, "deliverables/report.md", "# 渗透测试报告\n"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := o.ensureReportContract(p, "s8"); !ok {
		t.Fatal("deliverables/report.md 应归位到根目录后通过契约")
	}
	if _, err := o.exec.ReadFile(p.ID, "report.md"); err != nil {
		t.Fatal("归位后根目录 report.md 应存在")
	}
	// 根目录在位 → 直接通过
	if ok, _ := o.ensureReportContract(p, "s8"); !ok {
		t.Fatal("根目录 report.md 应直接通过契约")
	}
	// 非 s8 阶段零影响
	if ok, _ := o.ensureReportContract(p, "s7"); !ok {
		t.Fatal("报告契约只约束 s8")
	}
}

// TestV888StageStateTransitionsWiring 状态转移接线：终态集合判定 + 运行态互斥 +
// skipped（范围决策）不因收口语义假完成。
func TestV888StageStateTransitionsWiring(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	o.running = map[string]context.CancelFunc{}
	p := &store.Project{ID: "P-V888-ST", Target: "https://t.example.com", Authorized: true,
		Status: "paused", StageStates: map[string]*store.StageState{
			"s1": {Status: "done"}, "s2": {Status: "skipped"},
			"s3": {Status: "failed"}, "s4": {Status: "killed"},
		}}
	_ = st.SaveProject(p)
	o.liveP[p.ID] = p
	if !o.allStagesSettled(p) {
		t.Fatal("done/skipped/failed/killed 均为终态，应判定全部收敛")
	}
	p.StageStates["s5"] = &store.StageState{Status: "pending"}
	if o.allStagesSettled(p) {
		t.Fatal("存在 pending 阶段不得判定收敛（自动结项前提被破坏即阶段假完成）")
	}
	// 运行态互斥：项目运行中禁止并发触发阶段（同一状态机一个执行入口）
	o.heads = v888Heads(t)
	p2 := &store.Project{ID: "P-V888-ST2", Target: "https://t.example.com", Authorized: true, Status: "running"}
	_ = st.SaveProject(p2)
	if err := o.RunStage("P-V888-ST2", "s4"); err == nil || !strings.Contains(err.Error(), "运行中") {
		t.Fatalf("运行中项目应拒绝并发阶段触发: %v", err)
	}
}

// TestV888S6SkippedNotFakeDone skipped（范围决策）语义接线：s6 skipped 不是 done，
// 收口摘要保留范围决策原因（S7/S8 消费口径，v6.8.1）。
func TestV888S6SkippedNotFakeDone(t *testing.T) {
	o, _ := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V888-SKIP", Target: "https://t.example.com", Authorized: true, PostExploit: false}
	o.liveP[p.ID] = p
	state := &store.StageState{Status: "pending"}
	if !o.applyPostExploitGate(p, "s6", state) {
		t.Fatal("未勾选后渗透时 s6 应整段 skipped")
	}
	if state.Status == "done" {
		t.Fatal("范围决策跳过不得伪成 done（假完成）")
	}
	if !strings.Contains(state.Summary, "跳过") {
		t.Fatalf("skipped 摘要应保留范围决策原因供 S7/S8 消费: %s", state.Summary)
	}
}
