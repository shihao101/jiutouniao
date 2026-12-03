package engine

// v9.0.0 漏洞确证引擎回归测试（方案《九头鸟智能体深度优化改造方案》§13 v9.0 行/§1.2/§3.3）：
//   F-A 反证门（§1.2 四件套之一）：高危确证必须携带反证检查——排除替代解释（WAF 放行/
//      缓存污染/测试账号特权/版本误报/工具告警），零反证的高危确证确定性拒绝或降级；
//      前置条件结构化入账（preconditions）。
//   F-B Evidence 校验：s8 收口期对确证发现逐条复验 claims 判据串仍命中（证据漂移拦截，
//      防登记后文件变更/删除导致确证悬空）。
//   F-E 候选溯源（§3.3 候选→确证链路）：record_finding candidate_ref 双向留痕并自动归位候选。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// TestV900HighRiskConfirmedRequiresRefutation F-A：高危确证零反证拒绝；补反证放行；降疑似出路。
func TestV900HighRiskConfirmedRequiresRefutation(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-rce.txt", "GET /upload.sh → 200 id=root"); err != nil {
		t.Fatal(err)
	}
	// ① 高危确证零反证 → 拒绝
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"上传点可执行任意脚本","severity":"高","confidence":"确证","impact_rank":1,
		  "detail":"上传 .sh 后 GET 执行返回 id 输出，原文 evidence/s4-rce.txt",
		  "poc":[{"request":"GET /upload.sh HTTP/1.1","response":"HTTP/1.1 200 uid=0(root)"}]}`))
	if !strings.Contains(got, "反证") {
		t.Fatalf("① 高危确证零反证应拒绝: %s", truncateText(got, 260))
	}
	// ② 补反证（排除替代解释）→ 放行
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"上传点可执行任意脚本","severity":"高","confidence":"确证","impact_rank":1,
		  "detail":"上传 .sh 后 GET 执行返回 id 输出，原文 evidence/s4-rce.txt",
		  "poc":[{"request":"GET /upload.sh HTTP/1.1","response":"HTTP/1.1 200 uid=0(root)"}],
		  "refutations":[{"assumption":"WAF/网关对上传路径放行导致的假阳性","ruled_out":"直连后端端口复现同样回显，响应头无 WAF 指纹"},
		                 {"assumption":"测试账号自身特权导致的伪执行","ruled_out":"匿名会话投递同载荷复现"}]}`))
	if strings.Contains(got, "反证") && strings.Contains(got, "错误") {
		t.Fatalf("② 携带反证的高危确证不应拒绝: %s", truncateText(got, 260))
	}
	fs, _ := st.ListFindings(p.ID)
	var ok *store.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Title, "上传点") && len(f.Refutations) >= 2 {
			ok = f
		}
	}
	if ok == nil {
		t.Fatalf("② 反证应结构化入库: %+v", fs)
	}
	// ③ 中危确证不强制反证（反误报火力聚焦高危）
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"目录列举开启","severity":"中","confidence":"确证",
		  "detail":"/backup/ 返回索引页，原文 evidence/s4-rce.txt",
		  "poc":[{"request":"GET /backup/ HTTP/1.1","response":"HTTP/1.1 200 Index of /backup"}]}`))
	if strings.Contains(got, "反证") {
		t.Fatalf("③ 中危确证不应强制反证: %s", truncateText(got, 200))
	}
}

// TestV900PreconditionsField F-A：前置条件结构化入账并在回执带出。
func TestV900PreconditionsField(t *testing.T) {
	o, st, p := v889Orch(t)
	poc := []store.FindingPOC{{Request: "GET /api/x HTTP/1.1", Response: "HTTP/1.1 200 OK"}}
	id, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "预置项",
		Severity: "低", Detail: "d", Confidence: "疑似", POC: poc,
		Preconditions: []string{"需有效会话", "目标开启调试端点"}})
	if err != nil {
		t.Fatal(err)
	}
	fs2, _ := st.ListFindings(p.ID)
	var got *store.Finding
	for _, x := range fs2 {
		if x.ID == id {
			got = x
		}
	}
	if got == nil || len(got.Preconditions) != 2 {
		t.Fatalf("前置条件应结构化入账: %+v", got)
	}
	_ = o
}

// TestV900S8ClaimsReverify F-B：收口期 claims 复验——登记后证据文件被删/判据漂移即拦截。
func TestV900S8ClaimsReverify(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-c.txt", "token=QWER1234 accepted"); err != nil {
		t.Fatal(err)
	}
	claims := []store.FindingClaim{{File: "evidence/s4-c.txt", MustContain: "QWER1234"}}
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "弱令牌接受",
		Severity: "高", Detail: "d", Confidence: "确证", Claims: claims,
		POC: []store.FindingPOC{{Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200"}}}); err != nil {
		t.Fatal(err)
	}
	// 证据在位 → 无复验拦截
	for _, iss := range o.deterministicGate(p, "s8") {
		if strings.Contains(iss, "确证复验") {
			t.Fatalf("证据在位不应拦截: %s", iss)
		}
	}
	// 证据文件被替换 → 复验拦截（证据漂移，确证悬空）
	if _, err := o.exec.WriteFile(p.ID, "evidence/s4-c.txt", "内容已被替换 token=ZZZZ9999"); err != nil {
		t.Fatal(err)
	}
	issues := o.deterministicGate(p, "s8")
	if !govIssuesContain(issues, "确证复验") {
		t.Fatalf("证据漂移后 s8 收口应复验拦截: %v", issues)
	}
}

// TestV900CandidateProvenance F-E：candidate_ref 候选溯源双向留痕并自动归位。
func TestV900CandidateProvenance(t *testing.T) {
	o, st, p := v889Orch(t)
	cdID, err := st.AddCandidate(&store.Candidate{ProjectID: p.ID, Stage: "s4",
		Title: "疑似 IDOR 候选", EvidenceRef: "evidence/probe.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.exec.WriteFile(p.ID, "evidence/probe.txt", "GET /api/order/2 → 200 owner=B"); err != nil {
		t.Fatal(err)
	}
	// ① 幻影候选引用拒绝
	got := o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"越权读取订单","severity":"中","confidence":"疑似","candidate_ref":"CD-NOSUCH"}`))
	if !strings.Contains(got, "候选") {
		t.Fatalf("① 幻影候选引用应拒绝: %s", truncateText(got, 200))
	}
	// ② 合法引用 → finding.candidate_ref 入账 + 候选自动归位 finding
	got = o.dispatch(context.Background(), p, "s4", mkCall("record_finding",
		`{"title":"越权读取他人订单","severity":"高","confidence":"确证","candidate_ref":"`+cdID+`",
		  "detail":"A 账户读 B 订单，原文 evidence/probe.txt","impact_rank":3,
		  "poc":[{"request":"GET /api/order/2 HTTP/1.1","response":"HTTP/1.1 200 owner=B"}],
		  "refutations":[{"assumption":"对象默认公开导致的误判","ruled_out":"未认证请求同端点返回 401"}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("② 合法候选引用应成功: %s", truncateText(got, 260))
	}
	fs, _ := st.ListFindings(p.ID)
	var f *store.Finding
	for _, x := range fs {
		if x.CandidateRef == cdID {
			f = x
		}
	}
	if f == nil {
		t.Fatalf("② candidate_ref 应入账: %+v", fs)
	}
	cd, _ := st.GetCandidate(cdID)
	if cd.Disposition != "finding" || cd.DispositionRef != f.ID {
		t.Fatalf("② 候选应自动归位 finding: %+v", cd)
	}
	_ = time.Now
}
