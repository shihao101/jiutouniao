package engine

// v8.5.0 S3/S4（P2-11/12）规范假设集、假设密度与深度门槛矩阵测试——
// docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §二 S3/S4。
// 裁定口径：假设密度与深度门槛只作用于「深度类」（EXT 类且规范假设文件存在）；
// T0 探针类的阴性终态由 MCG 最小探针语义与 v7.7.1 基线降档治理，不做假设密度。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v850SetCanonical 注入规范假设集（测试钩子），返回恢复函数。
func v850SetCanonical(m map[string]*CanonicalHypotheses) func() {
	prev := canonicalHypothesesHook
	canonicalHypothesesHook = func(class string) *CanonicalHypotheses { return m[class] }
	return func() { canonicalHypothesesHook = prev }
}

func v850IDORHypotheses(n int) []any {
	fams := []string{"水平越权对象枚举", "垂直越权角色差分", "未授权方法差分", "对象标识可枚举", "批量导出"}
	out := []any{}
	for i := 0; i < n && i < len(fams); i++ {
		out = append(out, map[string]any{"family": fams[i], "result": "negative",
			"evidence_ref": "evidence/h" + string(rune('1'+i)) + ".txt"})
	}
	return out
}

// TestV850HypothesisDensityGate ruled_out 终态的规范假设密度门：低于阈值降级 needs_follow_up。
func TestV850HypothesisDensityGate(t *testing.T) {
	defer v850SetCanonical(map[string]*CanonicalHypotheses{
		"越权/IDOR": {Class: "越权/IDOR", DensityMin: 0.8,
			Families: []string{"水平越权对象枚举", "垂直越权角色差分", "未授权方法差分", "对象标识可枚举", "批量导出"}},
	})()
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-HYP", Name: "假设密度门", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	// ① 2/5 族（密度 0.4 < 0.8）→ 降级
	args := map[string]any{"endpoint": "https://a.example.com/api/u/1", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 密度门测试", "depth": "D2", "hypotheses": v850IDORHypotheses(2)}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "假设密度") {
		t.Fatalf("密度不足应降级并说明: %s", r)
	}
	cov, _ := o.store.ListCoverage(p.ID)
	if len(cov) != 1 || cov[0].Status != "needs_follow_up" {
		t.Fatalf("密度不足应落 needs_follow_up: %+v", cov)
	}

	// ② 4/5 族（0.8 ≥ 0.8）+ depth D2 → 放行 ruled_out，hypotheses 落库
	args2 := map[string]any{"endpoint": "https://a.example.com/api/u/1", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 密度门测试", "depth": "D2", "hypotheses": v850IDORHypotheses(4)}
	r2 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r2, "覆盖矩阵已更新") {
		t.Fatalf("密度达标应放行: %s", r2)
	}
	cov, _ = o.store.ListCoverage(p.ID)
	if len(cov) != 1 || cov[0].Status != "ruled_out" {
		t.Fatalf("密度达标应保持 ruled_out: %+v", cov)
	}
	if cov[0].HypothesesJSON == "" {
		t.Fatalf("hypotheses 应落库")
	}
	var parsed []map[string]any
	if err := json.Unmarshal([]byte(cov[0].HypothesesJSON), &parsed); err != nil || len(parsed) != 4 {
		t.Fatalf("hypotheses JSON 应可解析且 4 条: %s %v", cov[0].HypothesesJSON, err)
	}

	// ③ 阴性假设缺 evidence_ref → 拒收
	args3 := map[string]any{"endpoint": "https://a.example.com/api/u/2", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 密度门测试", "depth": "D2",
		"hypotheses": []any{map[string]any{"family": "水平越权对象枚举", "result": "negative"}}}
	r3 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args3)})
	if !strings.Contains(r3, "evidence_ref") {
		t.Fatalf("阴性假设缺证据应拒收: %s", r3)
	}
}

// TestV850DepthMatrixGate 深度门槛矩阵：深度类 ruled_out 要求 depth ≥ 类最低梯级。
func TestV850DepthMatrixGate(t *testing.T) {
	defer v850SetCanonical(map[string]*CanonicalHypotheses{
		"越权/IDOR": {Class: "越权/IDOR", DensityMin: 0.8, Families: []string{"水平越权对象枚举"}},
	})()
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-DEP", Name: "深度门槛矩阵", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	hyps := []any{map[string]any{"family": "水平越权对象枚举", "result": "negative", "evidence_ref": "evidence/h.txt"}}

	// ① 深度类无 depth → 降级（越权/IDOR 默认 min_depth=2 enforced）
	args := map[string]any{"endpoint": "https://a.example.com/api/u/3", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 深度门测试", "hypotheses": hyps}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "深度门槛") {
		t.Fatalf("深度类缺 depth 应降级: %s", r)
	}
	// ② depth D2 → 放行
	args2 := map[string]any{"endpoint": "https://a.example.com/api/u/3", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 深度门测试", "depth": "D2", "hypotheses": hyps}
	if r2 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)}); !strings.Contains(r2, "覆盖矩阵已更新") {
		t.Fatalf("depth 达标应放行: %s", r2)
	}
	// ③ D5 归一化（v8.5.0 阶梯扩展 D0-D5）
	args3 := map[string]any{"endpoint": "https://a.example.com/api/u/4", "vuln_class": "越权/IDOR（矩阵差分）",
		"classes": []any{"越权/IDOR"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 深度门测试", "depth": "D5", "hypotheses": hyps}
	if r3 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args3)}); !strings.Contains(r3, "覆盖矩阵已更新") {
		t.Fatalf("D5 应被归一化接受: %s", r3)
	}
	cov, _ := o.store.ListCoverage(p.ID)
	for _, c := range cov {
		if strings.Contains(c.Endpoint, "/api/u/4") && c.Depth != "D5" {
			t.Fatalf("D5 应落库: %+v", c)
		}
	}
	// ④ T0 探针类不做深度门槛（ruled_out 无 depth 放行）
	args4 := map[string]any{"endpoint": "https://a.example.com/x", "vuln_class": "CORS",
		"classes": []any{"CORS"}, "status": "ruled_out", "observed_result": "negative_valid",
		"notes": "v850 T0 探针类豁免"}
	if r4 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args4)}); !strings.Contains(r4, "覆盖矩阵已更新") {
		t.Fatalf("T0 探针类 ruled_out 无 depth 应放行: %s", r4)
	}
}
