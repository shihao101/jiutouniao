package engine

// v9.1.1 接线可达性核对回归测试（v8.9.2 死注入教训：契约层必须被生产路径真实消费）：
//   R1 引擎规划块进上下文包——s1-s9 每阶段渲染主责引擎规划（§三 归并表路由 + 台账同源
//      Steps），模型侧消费兑现（此前 registry 仅测试可达，生产零消费）。
//   R2 成本标注约定模型侧可见——plan_subtasks schema 声明「预计成本：N 轮」标注
//      （taskCostRe 解析源；模型不可见的调度能力=未交付）。

import (
	"encoding/json"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func TestV911EnginePlanReachable(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: "/api/x",
		VulnClass: "越权", Status: "needs_follow_up", Notes: "待复验"}); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	for stage, engine := range map[string]string{"s2": "asset", "s4": "verification", "s6": "attackpath", "s8": "reporting"} {
		pack := o.buildContextPackMode(p, stage, false)
		if !strings.Contains(pack, "主责引擎") {
			t.Fatalf("%s 上下文包应含主责引擎规划块（v9.1 §10.3 契约层生产消费）", stage)
		}
		if !strings.Contains(pack, engine) {
			t.Fatalf("%s 规划块应标注主责引擎 %s（§三 归并表）", stage, engine)
		}
	}
	// 无台账数据时块仍渲染（路由标注在场），有数据时含统计
	pack := o.buildContextPackMode(p, "s4", false)
	if !strings.Contains(pack, "needs_follow_up=1") {
		t.Fatalf("s4 规划块应含真实台账统计: %s", truncateText(pack, 400))
	}
}

func TestV911CostAnnotationSchema(t *testing.T) {
	o, _, _ := v888ToolSurfaceOrch(t)
	for _, td := range o.toolDefs() {
		if td.Name == "plan_subtasks" {
			b, _ := json.Marshal(td)
			if !strings.Contains(string(b), "预计成本") {
				t.Fatal("plan_subtasks schema 未声明预计成本标注约定（K 项调度对模型不可见=未交付）")
			}
			return
		}
	}
	t.Fatal("plan_subtasks 工具应在册")
}
