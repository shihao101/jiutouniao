package engine

// v8.9.1 批次回归测试（方案《九头鸟智能体深度优化改造方案》核对缺口修复）：
//   F1 §8.2/§10.4 任务前置条件——子任务依赖 depends_on：依赖未满足不得开始执行；
//      幻影依赖拒绝、环依赖计划拒绝（方案 §8.2 每个任务必须有明确依赖）。
//   F2 §12.2/§16 成本验收——keyFigures 补确证数与平均确证成本（token 口径），
//      s8 上下文块渲染（报告成本章节数据源；数字禁手写）。
//   F3 §5.1 EXPIRED 身份测试能力——会话失效与续期行为测试：显式 session_expiry_probe
//      探测旗标放行（审计留痕 identity-expiry-probe）；INVALID/REVOKED 不放行。

import (
	"context"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/credentials"
	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

// ---- F1 任务依赖 ----

func TestV891DependsOnPlanAndGate(t *testing.T) {
	o, st, p := v889Orch(t)
	// ① 幻影依赖拒绝（引用不存在的 id/标题）
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"B 任务","detail":"d","depends_on":["ST-NOSUCH"]}]}`))
	if !strings.Contains(got, "依赖") {
		t.Fatalf("① 幻影依赖应拒绝: %s", truncateText(got, 240))
	}
	// ② 同批按标题声明依赖：A→B（B 依赖 A）
	got = o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"A 指纹基线","detail":"先建基线"},
		          {"title":"B 差分验证","detail":"依赖 A 基线","depends_on":["A 指纹基线"]}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("② 同批标题依赖应成功: %s", truncateText(got, 240))
	}
	subs, _ := st.ListSubtasks(p.ID)
	var ta, tb *store.Subtask
	for _, x := range subs {
		if strings.HasPrefix(x.Title, "A ") {
			ta = x
		}
		if strings.HasPrefix(x.Title, "B ") {
			tb = x
		}
	}
	if ta == nil || tb == nil || len(tb.DependsOn) != 1 || tb.DependsOn[0] != ta.ID {
		t.Fatalf("② B 的依赖应解析为 A 的子任务 id: A=%+v B=%+v", ta, tb)
	}
	// ③ 依赖未满足不得开始执行
	got = o.dispatch(context.Background(), p, "s4", mkCall("update_subtask",
		`{"id":"`+tb.ID+`","status":"running"}`))
	if !strings.Contains(got, "依赖未满足") {
		t.Fatalf("③ 依赖未完成时 B 开工应被拒: %s", truncateText(got, 240))
	}
	// A 收口后 → B 可开工
	_ = o.dispatch(context.Background(), p, "s4", mkCall("update_subtask",
		`{"id":"`+ta.ID+`","status":"finished"}`))
	got = o.dispatch(context.Background(), p, "s4", mkCall("update_subtask",
		`{"id":"`+tb.ID+`","status":"running"}`))
	if strings.Contains(got, "依赖未满足") {
		t.Fatalf("③ A 收口后 B 应可开工: %s", truncateText(got, 240))
	}
}

func TestV891DependsOnCycleRejected(t *testing.T) {
	o, _, p := v889Orch(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"X 前置","detail":"d","depends_on":["Y 后置"]},
		          {"title":"Y 后置","detail":"d","depends_on":["X 前置"]}]}`))
	if !strings.Contains(got, "环依赖") {
		t.Fatalf("环依赖计划应拒绝（§8.2 依赖图必须无环）: %s", truncateText(got, 240))
	}
}

// ---- F2 确证成本统计 ----

func TestV891ConfirmedCostFigures(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "确认项",
		Severity: "高", Detail: "d", Confidence: "确证",
		POC: []store.FindingPOC{{Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "疑似项",
		Severity: "中", Detail: "d", Confidence: "疑似"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUsage(p.ID, "s4", 3000, 1000); err != nil {
		t.Fatal(err)
	}
	kf := o.keyFigures(p.ID)
	if v, ok := kf["findings_confirmed"].(int); !ok || v != 1 {
		t.Fatalf("findings_confirmed 应为 1: %+v", kf["findings_confirmed"])
	}
	if v, ok := kf["tokens_total"].(int64); !ok || v != 4000 {
		t.Fatalf("tokens_total 应为 4000: %+v", kf["tokens_total"])
	}
	if v, ok := kf["confirmed_cost_tokens"].(int64); !ok || v != 4000 {
		t.Fatalf("平均确证成本应为 4000: %+v", kf["confirmed_cost_tokens"])
	}
	// s8 上下文块渲染（报告成本章数据源，禁手写）
	blk := o.keyFiguresBlockForTest(p)
	if !strings.Contains(blk, "确证数") || !strings.Contains(blk, "平均确证成本") {
		t.Fatalf("关键数字块应渲染确证数与平均确证成本: %s", truncateText(blk, 300))
	}
}

// ---- F3 EXPIRED 会话失效探测许可 ----

func TestV891SessionExpiryProbe(t *testing.T) {
	o, st, p := v889Orch(t)
	if _, err := st.AddCredential(&store.CredentialRecord{ID: "cred-E1", ProjectID: p.ID,
		Target: "t.example.com", Identity: "stale", Kind: "bearer", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "stale",
		Kind: "authenticated", State: "active", CredentialRef: "cred-E1", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	// 默认：拦截
	if blocked, why := o.identityUsable(p, "cred-E1"); !blocked || !strings.Contains(why, "EXPIRED") {
		t.Fatalf("默认应拦 EXPIRED: %v %s", blocked, why)
	}
	// 显式探测旗标 → 放行（仅 EXPIRED；审计留痕）
	if blocked, _ := o.identityUsableFor(p, "cred-E1", true); blocked {
		t.Fatal("session_expiry_probe 显式旗标应放行 EXPIRED 会话失效测试（§5.1）")
	}
	evs, _ := st.ListEvidence(p.ID)
	found := false
	for _, e := range evs {
		if e.ApprovedBy == "identity-expiry-probe" {
			found = true
		}
	}
	if !found {
		t.Fatal("探测放行必须留审计（approved_by=identity-expiry-probe）")
	}
	// INVALID/REVOKED 不因旗标放行
	ids, _ := st.ListIdentities(p.ID)
	ids[0].State = "revoked"
	_ = st.UpsertIdentity(ids[0])
	if blocked, _ := o.identityUsableFor(p, "cred-E1", true); !blocked {
		t.Fatal("REVOKED 身份不得因探测旗标放行")
	}
}

// dispatch 级接线：http_request 带探测旗标走有效性门放行路径（不再返回拦截文案）。
func TestV891SessionExpiryProbeDispatchWiring(t *testing.T) {
	o, st, p := v889Orch(t)
	t.Setenv(credentials.EnvMasterKey, v560Key)
	svc, cerr := credentials.New(st)
	if cerr != nil {
		t.Fatal(cerr)
	}
	o.creds = svc
	o.approver = NewApprover(st, o.bus, "all") // 自动批准路径：聚焦身份门与连接层行为
	meta, perr := svc.Put(credentials.Input{ProjectID: p.ID, Target: "127.0.0.1",
		Identity: "stale2", Kind: "bearer", Secret: "expired-token-value"})
	if perr != nil {
		t.Fatal(perr)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := st.AddIdentity(&store.IdentityRecord{ProjectID: p.ID, Stage: "s5", Name: "stale2",
		Kind: "authenticated", State: "active", CredentialRef: meta.ID, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	args := `{"url":"http://127.0.0.1:9/","auth_ref":"` + meta.ID + `","session_expiry_probe":true,"reason":"会话失效行为验证：过期 token 应 401"}`
	res := o.dispatch(context.Background(), p, "s5", mkCall("http_request", args))
	if strings.Contains(res, "身份有效性门拦截") {
		t.Fatalf("探测旗标应绕过身份门（连接层错误可接受，不得是身份拦截）: %s", truncateText(res, 200))
	}
	// 无旗标 → 仍拦
	res = o.dispatch(context.Background(), p, "s5", mkCall("http_request",
		`{"url":"http://127.0.0.1:9/","auth_ref":"` + meta.ID + `","reason":"常规带态请求"}`))
	if !strings.Contains(res, "身份有效性门拦截") {
		t.Fatalf("无旗标带态请求应被身份门拦截: %s", truncateText(res, 200))
	}
	_ = tools.L0ReadOnly
}
