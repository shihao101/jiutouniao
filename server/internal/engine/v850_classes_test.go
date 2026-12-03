package engine

// v8.5.0 G1/P0-4 classes 结构化类声明测试——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G1。
// 行为变更（计划内）：T0 映射类的 update_coverage 必须显式携带 classes 白名单值，缺失直接拒收
// （禁止 notes 关键词反推，消灭 L2 单条条目顶多类）；非 T0 类可选携带，提供时同样过白名单。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// TestV850ClassesRequiredForT0MappedClass T0 映射漏洞类必须显式声明 classes。
func TestV850ClassesRequiredForT0MappedClass(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-CLS", Name: "classes 必填", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	// ① T0 映射类无 classes → 拒收
	args := map[string]any{"endpoint": "https://a.example.com/search", "vuln_class": "XSS（反射）",
		"status": "no_issue_found", "notes": "基线对照", "observed_result": "negative_valid"}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "classes") {
		t.Fatalf("T0 映射类缺 classes 应拒收并给出修复指引: %s", r)
	}

	// ② 显式合法 classes → 放行并落库
	args2 := map[string]any{"endpoint": "https://a.example.com/search", "vuln_class": "XSS（反射）",
		"status": "no_issue_found", "notes": "基线对照", "observed_result": "negative_valid",
		"classes": []any{"反射XSS探针"}}
	r2 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r2, "覆盖矩阵已更新") {
		t.Fatalf("合法 classes 应放行: %s", r2)
	}
	cov, _ := o.store.ListCoverage(p.ID)
	if len(cov) == 0 || len(cov[0].Classes) != 1 || cov[0].Classes[0] != "反射XSS探针" {
		t.Fatalf("classes 应落库: %+v", cov)
	}

	// ③ 白名单外 classes → 拒收
	args3 := map[string]any{"endpoint": "https://a.example.com/search", "vuln_class": "XSS（反射）",
		"status": "no_issue_found", "notes": "基线对照", "observed_result": "negative_valid",
		"classes": []any{"不存在的类"}}
	r3 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args3)})
	if !strings.Contains(r3, "classes") {
		t.Fatalf("白名单外 classes 应拒收: %s", r3)
	}
}

// TestV850ClassesOptionalForNonT0 非 T0 漏洞类 classes 可选，提供时过白名单。
func TestV850ClassesOptionalForNonT0(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-CLS2", Name: "classes 可选", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)

	// ① 非资产测绘类无 classes → 放行（非 T0 映射不强制）
	args := map[string]any{"endpoint": "https://a.example.com/", "vuln_class": "业务逻辑",
		"status": "no_issue_found", "notes": "基线", "observed_result": "negative_valid"}
	if r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)}); !strings.Contains(r, "覆盖矩阵已更新") {
		t.Fatalf("非 T0 类缺 classes 应放行: %s", r)
	}
	// ② 资产测绘类无 classes → 放行（asset 类不参与 MCG 格子）
	args2 := map[string]any{"endpoint": "https://a.example.com/", "vuln_class": "资产测绘·存活复核",
		"status": "needs_follow_up", "notes": "通道 000", "observed_result": "channel_blocked"}
	if r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)}); !strings.Contains(r, "覆盖矩阵已更新") {
		t.Fatalf("资产测绘类缺 classes 应放行: %s", r)
	}
	// ③ 非 T0 类带合法 classes → 放行并落库（越权为非盲态类，不触发 OOB 门）
	args3 := map[string]any{"endpoint": "https://a.example.com/", "vuln_class": "越权/IDOR（矩阵差分）",
		"status": "no_issue_found", "notes": "基线", "observed_result": "negative_valid",
		"classes": []any{"越权/IDOR"}}
	r3 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args3)})
	if !strings.Contains(r3, "覆盖矩阵已更新") {
		t.Fatalf("非 T0 类带合法 classes 应放行: %s", r3)
	}
	cov, _ := o.store.ListCoverage(p.ID)
	found := false
	for _, c := range cov {
		if c.VulnClass == "越权/IDOR（矩阵差分）" && len(c.Classes) == 1 && c.Classes[0] == "越权/IDOR" {
			found = true
		}
	}
	if !found {
		t.Fatalf("越权/IDOR classes 应落库: %+v", cov)
	}
	// ④ 非 T0 类带白名单外 classes → 拒收
	args4 := map[string]any{"endpoint": "https://a.example.com/", "vuln_class": "业务逻辑",
		"status": "no_issue_found", "notes": "基线", "observed_result": "negative_valid",
		"classes": []any{"乱写的类"}}
	r4 := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args4)})
	if !strings.Contains(r4, "classes") {
		t.Fatalf("白名单外 classes 应拒收: %s", r4)
	}
}

// TestV850TaxonomyT0Bridge vuln_class→T0 映射判定：映射类必填触发、非映射类豁免。
func TestV850TaxonomyT0Bridge(t *testing.T) {
	t0 := []string{"XSS（反射）", "注入（布尔盲）", "CORS", "CSRF", "点击劫持", "开放重定向",
		"未授权访问", "敏感文件/备份泄露", "信息泄露（调试日志）", "GraphQL 自述面"}
	non := []string{"资产测绘·存活复核", "业务逻辑", "SSRF（盲）", "越权/IDOR", "组件/CVE", "资产测绘（活跃子域主动测绘）"}
	tax := defaultClassTaxonomy()
	for _, vc := range t0 {
		if taxonomyT0For(tax, vc) == "" {
			t.Fatalf("%s 应映射到 T0 类", vc)
		}
	}
	for _, vc := range non {
		if taxonomyT0For(tax, vc) != "" {
			t.Fatalf("%s 不应映射到 T0 类（实=%s）", vc, taxonomyT0For(tax, vc))
		}
	}
}

var _ = store.CategoryForVulnClass // 保持 import 语义
