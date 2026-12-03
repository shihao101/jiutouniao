package engine

// v8.8.0 P0-05 证据-发现关联回归测试（方案《九头鸟智能体深度优化改造方案》§14.1 P0-05/§5.3）：
// 确证 Finding 必须关联有效证据；无证据不能确证（方案 §12.3 负向测试：Finding 状态为疑似，
// 报告尝试将其计入确证漏洞 → 引擎层拒绝）。有效证据四形态：
//   ①claims 判据串（已在工作区证据文件核验命中）
//   ②poc 请求/响应对（真实交互原文）
//   ③本阶段真实动作证据（引擎留痕的命令/文件证据；被治理门拦截的动作审计记录不算证据）
//   ④detail 引用工作区存在的 evidence/ 文件
// 修复前：零证据「确证」可直接入库（审计实证：零次成功请求仍标确证；v8.6.0 梯级门只覆盖
// rank≤3 的高危，中低危确证仍可零证据）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

func v888FindingProject(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-V888-FEV", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	return o, st, p
}

// TestV888ConfirmedFindingRequiresEvidence P0-05：零证据确证登记确定性拒绝并留审计。
func TestV888ConfirmedFindingRequiresEvidence(t *testing.T) {
	o, st, p := v888FindingProject(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"未授权访问管理面","severity":"中","detail":"疑似未授权可访问","confidence":"确证"}`))
	if !strings.Contains(got, "无证据不得确证") {
		t.Fatalf("零证据确证应被拒绝，实得: %s", truncateText(got, 240))
	}
	evs, _ := st.ListEvidence("P-V888-FEV")
	hit := false
	for _, e := range evs {
		if e.ApprovedBy == "finding-evidence-gate" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("拒绝必须留审计证据（approved_by=finding-evidence-gate）")
	}
	fs, _ := st.ListFindings("P-V888-FEV")
	if len(fs) != 0 {
		t.Fatalf("零证据确证不得入库，实得 %d 条", len(fs))
	}
}

// TestV888ConfirmedFindingWithPOCPasses P0-05：携带 POC 请求/响应对的确证合法入库。
func TestV888ConfirmedFindingWithPOCPasses(t *testing.T) {
	o, st, p := v888FindingProject(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"越权读取订单","severity":"高","detail":"A 账户可读 B 账户订单","confidence":"确证",
		  "poc":[{"request":"GET /api/order/2 HTTP/1.1\r\nHost: t\r\n","response":"HTTP/1.1 200 OK\r\n{\"owner\":\"B\"}"}],
		  "refutations":[{"assumption":"对象默认公开导致的误判","ruled_out":"未认证请求同端点返回 401"}]}`))
	if strings.Contains(got, "无证据不得确证") {
		t.Fatalf("带 POC 的确证不应被拒: %s", truncateText(got, 240))
	}
	fs, _ := st.ListFindings("P-V888-FEV")
	if len(fs) != 1 || fs[0].Confidence != "确证" {
		t.Fatalf("带 POC 的确证应入库，实得 %+v", fs)
	}
}

// TestV888ConfirmedFindingWithActionEvidencePasses P0-05：本阶段真实动作证据（引擎留痕）
// 支撑确证；被拦截动作的审计记录不算证据（Risk=Forbidden 不计入）。
func TestV888ConfirmedFindingWithActionEvidencePasses(t *testing.T) {
	o, st, p := v888FindingProject(t)
	if _, err := st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s4",
		Type: "command", Input: "curl -s https://t.example.com/admin", Output: "200 OK dashboard",
		Risk: tools.L0ReadOnly, ApprovedBy: "auto"}); err != nil {
		t.Fatal(err)
	}
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"管理面未鉴权可访问","severity":"中","detail":"匿名 200","confidence":"确证"}`))
	if strings.Contains(got, "无证据不得确证") {
		t.Fatalf("有真实动作证据的确证不应被拒: %s", truncateText(got, 240))
	}
}

// TestV888ConfirmedFindingEvidenceFileRefPasses P0-05：detail 引用工作区存在的 evidence/
// 文件即有效证据形态④；引用不存在的路径不算。
func TestV888ConfirmedFindingEvidenceFileRefPasses(t *testing.T) {
	o, _, p := v888FindingProject(t)
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-admin.txt", "HTTP/1.1 200 OK dashboard"); err != nil {
		t.Fatal(err)
	}
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"管理面未鉴权","severity":"中","detail":"匿名可访问，原文见 evidence/s4-admin.txt","confidence":"确证"}`))
	if strings.Contains(got, "无证据不得确证") {
		t.Fatalf("引用存在证据文件的确证不应被拒: %s", truncateText(got, 240))
	}
	// 引用不存在的文件 → 仍拒绝
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"后台泄露","severity":"低","detail":"详见 evidence/s4-not-exist.txt","confidence":"确证"}`))
	if !strings.Contains(got, "无证据不得确证") {
		t.Fatalf("引用不存在证据文件的确证应被拒: %s", truncateText(got, 240))
	}
}

// TestV888UpdateFindingConfirmRequiresEvidence P0-05：疑似→确证回写同款校验——
// 无证据的升级确定性拒绝；补 evidence/ 引用后放行（堵「登记降级→回写一键确证」旁路）。
func TestV888UpdateFindingConfirmRequiresEvidence(t *testing.T) {
	o, st, p := v888FindingProject(t)
	id, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "IDOR 疑似",
		Severity: "中", Detail: "待验证", Confidence: "疑似"})
	if err != nil {
		t.Fatal(err)
	}
	got := o.dispatch(context.Background(), p, "s4", mkCall("update_finding",
		`{"id":"`+id+`","confidence":"确证","reason":"复核确认"}`))
	if !strings.Contains(got, "无证据不得确证") {
		t.Fatalf("零证据疑似→确证回写应被拒，实得: %s", truncateText(got, 240))
	}
	if _, err := o.exec.WriteFile(p.ID, "evidence/s5-idor.txt", "GET /api/order/2 -> 200 owner=B"); err != nil {
		t.Fatal(err)
	}
	got = o.dispatch(context.Background(), p, "s4", mkCall("update_finding",
		`{"id":"`+id+`","confidence":"确证","reason":"已复现，原文见 evidence/s5-idor.txt"}`))
	if strings.Contains(got, "无证据不得确证") {
		t.Fatalf("补证据后的确证回写不应被拒: %s", truncateText(got, 240))
	}
}
