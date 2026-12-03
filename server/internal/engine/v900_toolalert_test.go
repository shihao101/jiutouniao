package engine

// v9.0.0 工具告警隔离回归测试（方案 §1.2：工具告警、版本命中或请求异常都不能单独作为
// 确证依据；§13 v9.0 误报回归集）：
//   source 溯源参数——manual_test（默认人工实测）/tool_alert/version_match/anomaly；
//   非实测来源 + 确证 → 引擎确定性降级疑似并建验证卡（回执给出转确证出路）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func TestV900ToolAlertNotConfirmed(t *testing.T) {
	o, st, p := v889Orch(t)
	// ① 工具告警来源直接确证 → 降级疑似（不得入库为确证）
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"nuclei 报 CVE-2024-1234 命中","severity":"高","confidence":"确证","source":"tool_alert",
		  "detail":"扫描器输出匹配签名","poc":[{"request":"GET / HTTP/1.1","response":"HTTP/1.1 200"}]}`))
	if strings.Contains(got, "已登记漏洞") && !strings.Contains(got, "疑似") && !strings.Contains(got, "降") {
		t.Fatalf("① 工具告警直接确证应降级疑似: %s", truncateText(got, 260))
	}
	fs, _ := st.ListFindings(p.ID)
	if len(fs) != 1 || fs[0].Confidence == "确证" {
		t.Fatalf("① 工具告警来源不得为确证: %+v", fs)
	}
	if fs[0].Source != "tool_alert" {
		t.Fatalf("① source 溯源应入账: %+v", fs[0])
	}
	// ② 版本命中来源确证 → 同款降级
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"Spring Actuator 版本命中","severity":"中","confidence":"确证","source":"version_match",
		  "detail":"指纹匹配受影响版本段"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("② 版本命中登记不应整体拒绝（降级疑似出路）: %s", truncateText(got, 260))
	}
	fs, _ = st.ListFindings(p.ID)
	for _, f := range fs {
		if f.Source == "version_match" && f.Confidence == "确证" {
			t.Fatalf("② 版本命中来源不得为确证: %+v", f)
		}
	}
	// ③ 人工实测来源不受影响（确证照常，反证门/证据门仍约束）
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-v.txt", "GET /backup/ → Index of /backup"); err != nil {
		t.Fatal(err)
	}
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"目录列举开启","severity":"中","confidence":"确证","source":"manual_test",
		  "detail":"实测 /backup/ 返回索引页，原文 evidence/s4-v.txt",
		  "poc":[{"request":"GET /backup/ HTTP/1.1","response":"HTTP/1.1 200 Index of /backup"}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("③ 人工实测确证不应被拒: %s", truncateText(got, 260))
	}
	fs, _ = st.ListFindings(p.ID)
	var manual *store.Finding
	for _, f := range fs {
		if f.Source == "manual_test" && f.Confidence == "确证" {
			manual = f
		}
	}
	if manual == nil {
		t.Fatalf("③ 人工实测确证应入库: %+v", fs)
	}
}
