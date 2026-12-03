package engine

// v9.1.0 动态任务图与成本调度回归测试（方案《九头鸟智能体深度优化改造方案》§13 v9.1 行）：
//   E1 五引擎接口契约层（§10.3 Engine interface 建议设计落地）：Engine/ExecutionPlan/
//      EngineResult/ValidationResult/EngineTask + Registry 五引擎注册（Name 唯一）。
//      渐进落地口径（§10：先拆职责再迁移）：引擎 Plan 委托真实台账统计（非空壳），
//      Execute 强制统一网关（fail-closed）。
//   E2 阶段→引擎路由（§三 归并表）：s1/s2→E1 资产与情报、s3→E2 攻击面与策略、
//      s4/s5→E3 漏洞发现与验证、s6/s7→E4 攻击路径与影响、s8/s9→E5 报告与复测。
//   E3 Execute 统一网关约束（§10.3）：引擎 Execute 无网关即拒绝（模型/引擎不掌握执行权）。
//   E4 成本调度（§8.3 P=αV+βC+γI+δR−λK）：子任务预计成本标注进排序（K 项惩罚）。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestV910EngineRegistry E1：五引擎注册齐全、Name 唯一、接口完整。
func TestV910EngineRegistry(t *testing.T) {
	o, _, _ := v889Orch(t)
	reg := o.engineRegistry()
	if reg == nil {
		t.Fatal("引擎注册表应可用")
	}
	if len(reg.All()) != 5 {
		t.Fatalf("应注册五个引擎（E1-E5），实得 %d", len(reg.All()))
	}
	names := map[string]bool{}
	for _, e := range reg.All() {
		if e.Name() == "" {
			t.Fatal("引擎 Name 不得为空")
		}
		if names[e.Name()] {
			t.Fatalf("引擎 Name 重复: %s", e.Name())
		}
		names[e.Name()] = true
	}
	for _, want := range []string{"asset", "strategy", "verification", "attackpath", "reporting"} {
		if !names[want] {
			t.Fatalf("缺引擎 %s（方案 §2.2 E1-E5）", want)
		}
	}
}

// TestV910StageEngineRouting E2：阶段→引擎路由逐阶段断言（§三 归并表）。
func TestV910StageEngineRouting(t *testing.T) {
	o, _, _ := v889Orch(t)
	reg := o.engineRegistry()
	routing := map[string]string{
		"s1": "asset", "s2": "asset",
		"s3": "strategy",
		"s4": "verification", "s5": "verification",
		"s6": "attackpath", "s7": "attackpath",
		"s8": "reporting", "s9": "reporting",
	}
	for stage, want := range routing {
		e := reg.ForStage(stage)
		if e == nil || e.Name() != want {
			t.Fatalf("%s 应路由到 %s，实得 %v（§三 归并表）", stage, want, e)
		}
	}
	if reg.ForStage("specA") != nil {
		t.Fatal("专项未指定主责引擎时应返回 nil（§十一：专项按目标类型路由到 E1/E2/E3，不设独立引擎）")
	}
}

// TestV910EnginePlanGrounded E1：Plan 委托真实台账统计（非空壳）——验证引擎的规划
// 含覆盖缺口与疑似发现统计（§3.3 E3 内部 Test Planner 的事实源）。
func TestV910EnginePlanGrounded(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: "/api/x",
		VulnClass: "越权", Status: "needs_follow_up", Notes: "待复验"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "疑似 IDOR",
		Severity: "中", Detail: "d", Confidence: "疑似"}); err != nil {
		t.Fatal(err)
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T1", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o}}
	plan, err := e.Plan(task)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan.Steps, "\n")
	if !strings.Contains(joined, "needs_follow_up") || !strings.Contains(joined, "疑似") {
		t.Fatalf("验证引擎规划应含真实台账统计（缺口/疑似数）: %s", truncateText(joined, 300))
	}
}

// TestV910ExecuteGatewayRequired E3：Execute 无统一网关 fail-closed（§10.3：
// Execute 只能通过统一 Gateway 执行动作；引擎不能直接修改授权/范围/执行档）。
func TestV910ExecuteGatewayRequired(t *testing.T) {
	o, _, _ := v889Orch(t)
	reg := o.engineRegistry()
	for _, e := range reg.All() {
		task := &EngineTask{ID: "T-G", ProjectID: "P-G", Stage: "s4", Target: "t.example.com", Gateway: nil}
		res, err := e.Execute(task, &ExecutionPlan{Engine: e.Name(), Steps: []string{"probe"}})
		if err == nil || res != nil {
			t.Fatalf("引擎 %s 无网关 Execute 必须 fail-closed（模型/引擎不掌握执行权）", e.Name())
		}
	}
}

// TestV910CostSchedulingK E4：预计成本标注进排序——同价值任务高成本沉底（§8.3 −λK）。
func TestV910CostSchedulingK(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.AddSubtask(&store.Subtask{ProjectID: p.ID, Stage: "s4",
		Title: "A 轻量探针", Detail: "GET 存活探测", Status: "created"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSubtask(&store.Subtask{ProjectID: p.ID, Stage: "s4",
		Title: "B 深度链验证", Detail: "预计成本：8 轮（全链投递+反证）", Status: "created"}); err != nil {
		t.Fatal(err)
	}
	ranked := o.rerankSubtasks(p, "s4")
	if len(ranked) != 2 {
		t.Fatalf("应排序 2 项，实得 %d", len(ranked))
	}
	if ranked[0].Title[:1] != "A" {
		t.Fatalf("高成本任务应沉底（K 项惩罚），实得首序: %s / %s", ranked[0].Title, ranked[1].Title)
	}
	if !strings.Contains(ranked[1].PriorityWhy, "成本") {
		t.Fatalf("沉底依据应标注成本因子: %s", ranked[1].PriorityWhy)
	}
}
