package engine

// v9.0.1 交叉一致性核对回归测试（v8.8-v9.0 全量核对轮）：
//   C1 §1.2 告警隔离出路闭环——tool_alert 降级疑似后经 update_finding 回写确证：
//      必须显式声明实测复现（source=manual_test 翻转留痕）才放行；否则引擎与离线
//      误报门对同一终态给出矛盾判定（引擎放行、离线拦），构成口径分裂。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func TestV901ToolAlertUpgradeRequiresSourceFlip(t *testing.T) {
	o, st, p := v889Orch(t)
	// 登记工具告警来源（引擎降级疑似）
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"扫描器报告 SQLi 命中","severity":"高","confidence":"确证","source":"tool_alert",
		  "detail":"告警输出匹配签名","poc":[{"request":"GET /a?id=1 HTTP/1.1","response":"HTTP/1.1 200"}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("前置：tool_alert 登记应降级疑似而非拒绝: %s", truncateText(got, 240))
	}
	fs, _ := st.ListFindings(p.ID)
	var f *store.Finding
	for _, x := range fs {
		if x.Source == "tool_alert" {
			f = x
		}
	}
	if f == nil || f.Confidence != "疑似" {
		t.Fatalf("前置：应存在疑似态 tool_alert 发现: %+v", f)
	}
	// ① 未声明实测来源回写确证 → 拒绝（与离线误报门同口径）
	got = o.dispatch(context.Background(), p, "s4", mkCall("update_finding",
		`{"id":"`+f.ID+`","confidence":"确证","reason":"人工复测确认","refutations":[{"assumption":"签名误报","ruled_out":"手工注入复现同样回显"}]}`))
	if !strings.Contains(got, "实测") {
		t.Fatalf("① 非实测来源回写确证应要求显式来源翻转: %s", truncateText(got, 260))
	}
	if f2, _ := st.ListFindings(p.ID); len(f2) > 0 {
		for _, x := range f2 {
			if x.ID == f.ID && x.Confidence == "确证" {
				t.Fatal("① 回写被拒后不得入库确证")
			}
		}
	}
	// ② 显式 source=manual_test（实测复现后来源翻转）+ 反证 → 放行且 Source 翻转留痕
	got = o.dispatch(context.Background(), p, "s4", mkCall("update_finding",
		`{"id":"`+f.ID+`","confidence":"确证","source":"manual_test","reason":"已人工实测复现：注入载荷回显库表数据，原文 evidence/s4-sqli.txt",
		  "refutations":[{"assumption":"签名误报","ruled_out":"手工注入复现同样回显"}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("② 显式实测翻转回写应放行: %s", truncateText(got, 260))
	}
	f2, _ := st.ListFindings(p.ID)
	for _, x := range f2 {
		if x.ID == f.ID {
			if x.Confidence != "确证" || x.Source != "manual_test" {
				t.Fatalf("② 回写后应确证且来源翻转为 manual_test: %+v", x)
			}
		}
	}
	// 时间线留痕含来源翻转
	tl, _ := st.ListTimeline(p.ID)
	flipped := false
	for _, e := range tl {
		if strings.Contains(e.Event, "发现修订") && strings.Contains(e.Detail, "source") {
			flipped = true
		}
	}
	if !flipped {
		t.Fatal("② 来源翻转必须留痕时间线")
	}
}
