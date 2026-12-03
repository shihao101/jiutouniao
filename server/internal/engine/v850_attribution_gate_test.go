package engine

// v8.5.0 G4 归因失败硬拦截测试——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G4。
// 行为变更（计划内）：多目标项目 matchedTargets < len(targets)/2 时由提示级软放行改为收口硬拦截，
// 缺口点名 + 可执行修补指令（显式写 targets/notes 目标-实例映射）；matched ≥ 半数保持放行。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v850NoAttributionCov 写入无任何目标归因的覆盖条目（endpoint 不含主机、无 targets）。
func v850NoAttributionCov(t *testing.T, o *Orchestrator, p *store.Project, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		args := map[string]any{"endpoint": "/api/probe-" + string(rune('a'+i)), "vuln_class": "敏感文件/备份泄露", "classes": []any{"敏感文件/备份泄露"},
			"status": "no_issue_found", "notes": "v850 归因测试：基线阴性对照", "observed_result": "negative_valid"}
		r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
		if !strings.Contains(r, "覆盖矩阵已更新") && !strings.Contains(r, "错误") {
			t.Fatalf("update_coverage 应可执行: %s", r)
		}
	}
}

// TestV850AttributionGapHardBlocks 多目标项目全覆盖归因缺失时收口硬拦截。
func TestV850AttributionGapHardBlocks(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-ATTR", Name: "归因硬拦截", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	v850NoAttributionCov(t, o, p, 3)

	issues := o.coverageGateIssues(p, "s4")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "归因") {
		t.Fatalf("全覆盖归因缺失应硬拦截并说明归因缺口: %s", joined)
	}
	for _, want := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺口应点名目标 %s: %s", want, joined)
		}
	}
	if !strings.Contains(joined, "targets") {
		t.Fatalf("应给出可执行修补指令（显式 targets 映射）: %s", joined)
	}
}

// TestV850AttributionMajorityMatchedPasses 归因过半数目标时不拦截。
func TestV850AttributionMajorityMatchedPasses(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-V850-ATTR2", Name: "归因过半放行", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com",
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	// 两条条目归因 a/b（2/3 ≥ 半数），覆盖 a/b 的全部 T0 类——coverageGate 的目标×类缺口
	// 会拦 c 的类缺口，但那是既有 G2 语义；本测试只断言不出现「归因」类拦截项
	for _, tHost := range []string{"a.example.com", "b.example.com"} {
		for _, cls := range []struct{ vc, class, note string }{
			{"敏感文件/备份泄露", "敏感文件/备份泄露", "环境指纹基线"},
			{"CORS", "CORS", "Origin 反射判据"},
			{"CSRF", "CSRF", "表单 token 判据"},
			{"点击劫持", "点击劫持", "XFO 判据"},
			{"开放重定向", "开放重定向", "Location 判据"},
			{"注入（布尔盲）", "注入探针", "单发布尔判据"},
			{"XSS（反射）", "反射XSS探针", "随机标记判据"},
			{"未授权访问", "未授权/CMS管理面", "门控存在性"},
		} {
			args := map[string]any{"endpoint": "https://" + tHost + "/", "vuln_class": cls.vc,
				"status": "no_issue_found", "notes": "v850 归因过半测试：" + cls.note, "observed_result": "negative_valid",
				"classes": []any{cls.class},
				"targets": []any{tHost}}
			if r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)}); strings.Contains(r, "错误") {
				t.Fatalf("update_coverage 应放行: %s", r)
			}
		}
	}
	issues := o.coverageGateIssues(p, "s4")
	for _, iss := range issues {
		if strings.Contains(iss, "归因") {
			t.Fatalf("归因过半不应出现归因拦截: %v", issues)
		}
	}
}

var _ = store.CategoryForVulnClass // 保持 import 语义
