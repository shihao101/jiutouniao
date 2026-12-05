package engine

// v8.9.0 统一身份与凭证模型回归测试（方案《九头鸟智能体深度优化改造方案》§5.1/§6.2/§13 v8.9 行）：
//   1. Identity 台账：kind 五类（anonymous/authenticated/low_privilege/high_privilege/service）
//      × state 四态（active/expired/invalid/revoked）——与方案 §5.1 七态一一对应
//      （ANONYMOUS/AUTHENTICATED/LOW_PRIVILEGE/HIGH_PRIVILEGE/SERVICE_IDENTITY=kind+active，
//      EXPIRED/INVALID=state）；凭据引用非明文（credential_ref 必须指向真实 cred- 记录）。
//   2. 身份有效性门：带态注入（http_request auth_ref / cred_command）前校验引用身份的
//      有效性状态与当前任务使用许可（§5.1）；EXPIRED/INVALID/REVOKED 一律 fail-closed。
//   3. 覆盖单元身份维（§5.2）：update_coverage identity_ref；身份矩阵引擎投影交付物
//      identity-matrix.engine.md（§6.2 灰盒关键交付物=身份矩阵/接口授权矩阵/对象归属矩阵）。
//   4. 灰盒身份矩阵缺口门：多身份项目收口时身份维覆盖缺失即拦截。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

func v889Orch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.liveP = map[string]*store.Project{}
	p := &store.Project{ID: "P-V889", Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused",
		StageStates: map[string]*store.StageState{}} // v10.1.2：brain 自主评审写 StageStates["s4"]，nil map 会 panic
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestV889IdentityStoreCRUD 台账 CRUD 与七态映射。
func TestV889IdentityStoreCRUD(t *testing.T) {
	o, st, p := v889Orch(t)
	now := time.Now()
	id, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "operator",
		Kind: "authenticated", State: "active", Role: "admin", Tenant: "t1",
		Source: "user-provided", AuthMethod: "bearer", CredentialRef: "cred-X",
		AcquiredAt: now})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetIdentity(p.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "authenticated" || got.State != "active" {
		t.Fatalf("CRUD 读回不符: %+v", got)
	}
	if IdentityStateLabel(got) != "AUTHENTICATED" {
		t.Fatalf("§5.1 七态映射错：kind=authenticated+active 应标 AUTHENTICATED，实得 %s", IdentityStateLabel(got))
	}
	// EXPIRED/INVALID = state 维
	got.State = "expired"
	_ = st.UpsertIdentity(got)
	if IdentityStateLabel(got) != "EXPIRED" {
		t.Fatalf("state=expired 应标 EXPIRED，实得 %s", IdentityStateLabel(got))
	}
	// 过期时间到点 → 有效状态自动降 EXPIRED（身份有效性）
	got.State = "active"
	past := time.Now().Add(-time.Hour)
	got.ExpiresAt = &past
	if IdentityStateLabel(got) != "EXPIRED" {
		t.Fatalf("ExpiresAt 已过应判 EXPIRED，实得 %s", IdentityStateLabel(got))
	}
	_ = o
}

// TestV889RecordIdentityTool record_identity：白名单/凭据引用/明文拒绝/自动关联证据。
func TestV889RecordIdentityTool(t *testing.T) {
	o, st, p := v889Orch(t)
	// ① kind 白名单
	got := o.dispatch(context.Background(), p, "s5", mkCall("record_identity",
		`{"name":"op1","kind":"superadmin"}`))
	if !strings.Contains(got, "kind") {
		t.Fatalf("① 非法 kind 应拒绝: %s", truncateText(got, 200))
	}
	// ② 明文凭据拒绝——台账只收凭据引用
	got = o.dispatch(context.Background(), p, "s5", mkCall("record_identity",
		`{"name":"op1","kind":"authenticated","secret":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.x","note":"登录态"}`))
	if !strings.Contains(got, "明文凭据") {
		t.Fatalf("② 明文凭据参数应拒绝: %s", truncateText(got, 200))
	}
	// ③ credential_ref 必须指向真实 cred- 记录
	got = o.dispatch(context.Background(), p, "s5", mkCall("record_identity",
		`{"name":"op1","kind":"authenticated","credential_ref":"cred-NOSUCH","auth_method":"bearer"}`))
	if !strings.Contains(got, "cred-") {
		t.Fatalf("③ 幻影凭据引用应拒绝: %s", truncateText(got, 200))
	}
	// ④ 匿名身份（无凭据引用）合法入库
	got = o.dispatch(context.Background(), p, "s5", mkCall("record_identity",
		`{"name":"anon","kind":"anonymous","source":"blackbox","note":"未认证访问面"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("④ 匿名身份登记不应拒绝: %s", truncateText(got, 200))
	}
	ids, _ := st.ListIdentities(p.ID)
	if len(ids) != 1 || ids[0].Kind != "anonymous" {
		t.Fatalf("④ 匿名身份应入库: %+v", ids)
	}
	// ⑤ 自动关联本阶段真实动作证据
	if _, err := st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s5",
		Type: "command", Input: "curl -s https://t.example.com/me", Output: "401",
		Risk: tools.L0ReadOnly}); err != nil {
		t.Fatal(err)
	}
	got = o.dispatch(context.Background(), p, "s5", mkCall("record_identity",
		`{"name":"op2","kind":"authenticated","role":"user","auth_method":"cookie","note":"会话 cookie 已入凭据仓库"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("⑤ 无凭据引用的认证身份（凭据后续补挂）不应拒绝: %s", truncateText(got, 200))
	}
	ids, _ = st.ListIdentities(p.ID)
	var op2 *store.IdentityRecord
	for _, x := range ids {
		if x.Name == "op2" {
			op2 = x
		}
	}
	if op2 == nil || len(op2.EvidenceIDs) == 0 {
		t.Fatalf("⑤ 身份台账应自动关联本阶段动作证据: %+v", op2)
	}
}

// TestV889UpdateIdentityStateFlow update_identity：状态流转必留痕。
func TestV889UpdateIdentityStateFlow(t *testing.T) {
	o, st, p := v889Orch(t)
	id, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "svc",
		Kind: "service", State: "active"})
	if err != nil {
		t.Fatal(err)
	}
	got := o.dispatch(context.Background(), p, "s6", mkCall("update_identity",
		`{"id":"`+id+`","state":"invalid","reason":"服务端已重置该服务身份，旧会话全量失效"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("状态流转应成功: %s", truncateText(got, 200))
	}
	g, _ := st.GetIdentity(p.ID, id)
	if g.State != "invalid" || g.UpdatedBy == "" {
		t.Fatalf("状态应落 invalid 且留痕: %+v", g)
	}
	// reason 必填
	got = o.dispatch(context.Background(), p, "s6", mkCall("update_identity",
		`{"id":"`+id+`","state":"active"}`))
	if !strings.Contains(got, "reason") {
		t.Fatalf("缺 reason 的状态流转应拒绝: %s", truncateText(got, 200))
	}
}

// TestV889IdentityValidityGate 身份有效性门：失效身份的凭据带态注入 fail-closed。
func TestV889IdentityValidityGate(t *testing.T) {
	o, st, p := v889Orch(t)
	// 凭据在库
	if _, err := st.AddCredential(&store.CredentialRecord{ID: "cred-T1", ProjectID: p.ID,
		Target: "t.example.com", Identity: "op", Kind: "bearer", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	// 无身份台账记录 → 不拦（向后兼容：老流程凭据直用）
	if blocked, why := o.identityUsable(p, "cred-T1"); blocked {
		t.Fatalf("无台账记录不应拦（向后兼容）: %s", why)
	}
	// 台账标记 expired → 拦
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "op",
		Kind: "authenticated", State: "active", CredentialRef: "cred-T1", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	blocked, why := o.identityUsable(p, "cred-T1")
	if !blocked || !strings.Contains(why, "EXPIRED") {
		t.Fatalf("过期身份的凭据带态注入应拦（EXPIRED）: %v %s", blocked, why)
	}
	// 刷新有效期+确认 active → 放行
	ids, _ := st.ListIdentities(p.ID)
	ids[0].ExpiresAt = nil
	ids[0].State = "active"
	_ = st.UpsertIdentity(ids[0])
	if blocked, _ := o.identityUsable(p, "cred-T1"); blocked {
		t.Fatal("有效身份应放行带态注入")
	}
	// revoked → 拦
	ids[0].State = "revoked"
	_ = st.UpsertIdentity(ids[0])
	if blocked, why := o.identityUsable(p, "cred-T1"); !blocked || !strings.Contains(why, "REVOKED") {
		t.Fatalf("吊销身份应拦: %v %s", blocked, why)
	}
}

// TestV889CoverageIdentityRefAndMatrix 覆盖单元身份维 + 引擎矩阵投影。
func TestV889CoverageIdentityRefAndMatrix(t *testing.T) {
	o, st, p := v889Orch(t)
	idn, _ := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "viewer",
		Kind: "low_privilege", State: "active", Role: "viewer"})
	// update_coverage 带 identity_ref
	got := o.dispatch(context.Background(), p, "s5", mkCall("update_coverage",
		`{"endpoint":"/api/admin","vuln_class":"越权","status":"no_issue_found","observed_result":"negative_valid","notes":"viewer 403","identity_ref":"`+idn+`"}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("带身份维覆盖登记应成功: %s", truncateText(got, 240))
	}
	cov, _ := st.ListCoverage(p.ID)
	if len(cov) != 1 || cov[0].IdentityRef != idn {
		t.Fatalf("identity_ref 应落库: %+v", cov)
	}
	// 幻影身份引用拒绝
	got = o.dispatch(context.Background(), p, "s5", mkCall("update_coverage",
		`{"endpoint":"/api/x","vuln_class":"越权","status":"needs_follow_up","notes":"待测","identity_ref":"idn-GHOST"}`))
	if !strings.Contains(got, "身份") {
		t.Fatalf("幻影身份引用应拒绝: %s", truncateText(got, 240))
	}
	// 引擎矩阵投影交付物（含身份行与覆盖分组）
	draft := o.identityMatrixDraft(p)
	if !strings.Contains(draft, "身份矩阵") || !strings.Contains(draft, "viewer") || !strings.Contains(draft, "/api/admin") {
		t.Fatalf("身份矩阵投影应含身份行与覆盖分组: %s", truncateText(draft, 300))
	}
}

// TestV889GrayboxMatrixGapGate 灰盒身份矩阵缺口门：多身份项目零身份维覆盖 → s6 收口拦截。
func TestV889GrayboxMatrixGapGate(t *testing.T) {
	o, st, p := v889Orch(t)
	for _, name := range []string{"viewer", "operator"} {
		_, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: name,
			Kind: "authenticated", State: "active", Role: name})
		if err != nil {
			t.Fatal(err)
		}
	}
	// 零身份维覆盖 → 拦
	issues := o.deterministicGate(p, "s6")
	if !govIssuesContain(issues, "身份矩阵") {
		t.Fatalf("多身份项目零身份维覆盖应在 s6 收口拦截: %v", issues)
	}
	// 登记身份维单元 → 放行
	idn, _ := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s6", Name: "auditor",
		Kind: "low_privilege", State: "active"})
	if _, err := st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: "/api/list",
		VulnClass: "越权", Status: "no_issue_found", ObservedResult: "negative_valid",
		IdentityRef: idn, Notes: "auditor 只读一致"}); err != nil {
		t.Fatal(err)
	}
	for _, iss := range o.deterministicGate(p, "s6") {
		if strings.Contains(iss, "身份矩阵") {
			t.Fatalf("身份维已登记不应再拦: %s", iss)
		}
	}
}

// TestV889IdentityContextBlock 身份台账上下文注入（s4/s5/s6 消费）。
func TestV889IdentityContextBlock(t *testing.T) {
	o, st, p := v889Orch(t)
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "stale",
		Kind: "authenticated", State: "active", ExpiresAt: &past, CredentialRef: "cred-T9"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "fresh",
		Kind: "high_privilege", State: "active"}); err != nil {
		t.Fatal(err)
	}
	blk := o.identityLedgerBlock(p)
	if !strings.Contains(blk, "身份台账") || !strings.Contains(blk, "EXPIRED") || !strings.Contains(blk, "fresh") {
		t.Fatalf("身份台账块应含七态标注与失效警示: %s", truncateText(blk, 300))
	}
}
