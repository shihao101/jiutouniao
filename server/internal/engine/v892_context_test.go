package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// TestV892IdentityBlockReachable 身份台账块经 buildContextPack 真实可达（s4/s5/s6）。
func TestV892IdentityBlockReachable(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "op",
		Kind: "authenticated", State: "active", CredentialRef: "cred-R"}); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "stale",
		Kind: "authenticated", State: "active", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"s4", "s5", "s6"} {
		pack := o.buildContextPackMode(p, stage, false)
		if !strings.Contains(pack, "身份台账") {
			t.Fatalf("%s 上下文包应含身份台账块（v8.9 §5.1 消费通道，修复前死注入不可达）", stage)
		}
	}
	// 非 s4/s5/s6 阶段不注入（s8 已有专属块集）
	if pack := o.buildContextPackMode(p, "s3", false); strings.Contains(pack, "身份台账（v8.9.0") {
		t.Fatal("s3 不应注入身份台账块")
	}
}

// TestV892MatrixGateNAExemption 缺口门 N/A 豁免：s6 交付物声明身份矩阵 N/A 与原因 → 放行
//（门文案承诺的豁免路径必须有引擎侧兑现，修复前声明了仍拦）。
func TestV892MatrixGateNAExemption(t *testing.T) {
	o, st, p := v889Orch(t)
	for _, name := range []string{"viewer", "operator"} {
		if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5",
			Name: name, Kind: "authenticated", State: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	if !govIssuesContain(o.deterministicGate(p, "s6"), "身份矩阵") {
		t.Fatal("前置：零身份维覆盖应先被拦")
	}
	if _, err := o.exec.WriteFile(p.ID, "deliverables/s6-权限矩阵.md",
		"# 权限矩阵\n\n## 身份矩阵\nN/A：单租户应用无横向授权差异面，仅匿名/登录两态且差异已在覆盖矩阵匿名单元登记，原因：无对象归属差异。\n"); err != nil {
		t.Fatal(err)
	}
	for _, iss := range o.deterministicGate(p, "s6") {
		if strings.Contains(iss, "身份矩阵") {
			t.Fatalf("N/A 豁免声明后不应再拦: %s", iss)
		}
	}
}

// TestV892ToolSchemaDeclarations 工具 schema 声明核对：depends_on / session_expiry_probe
// 必须在工具面参数描述中（模型侧可见性；§7.1 Tool Contract）。
func TestV892ToolSchemaDeclarations(t *testing.T) {
	o, _, _ := v888ToolSurfaceOrch(t)
	var planSchema, httpSchema string
	for _, td := range o.toolDefs() {
		if td.Name == "plan_subtasks" {
			b, _ := json.Marshal(td)
			planSchema = string(b)
		}
		if td.Name == "http_request" {
			b, _ := json.Marshal(td)
			httpSchema = string(b)
		}
	}
	if !strings.Contains(planSchema, "depends_on") {
		t.Fatal("plan_subtasks schema 未声明 depends_on（模型不可见的依赖能力=未交付）")
	}
	if !strings.Contains(httpSchema, "session_expiry_probe") {
		t.Fatal("http_request schema 未声明 session_expiry_probe")
	}
}

// TestV892LedgerReadFailureFailClosed 台账读取失败 → fail-closed 拦截且给修复指引。
func TestV892LedgerReadFailureFailClosed(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.AddCredential(&store.CredentialRecord{ID: "cred-F1", ProjectID: p.ID,
		Target: "t.example.com", Identity: "x", Kind: "bearer", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	// 关闭底层库连接模拟读取失败（引擎侧必须 fail-closed 且给指引，不得静默放行）
	_ = st.Close()
	blocked, why := o.identityUsableFor(p, "cred-F1", false)
	if !blocked {
		t.Fatal("台账读取失败必须 fail-closed 拦截")
	}
	if why == "" {
		t.Fatal("拦截必须带修复指引（不得静默空消息）")
	}
}
