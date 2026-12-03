package engine

// v9.2.1 卡门旁路核对回归测试（§6.3：红队模式不等于关闭限制——不能因项目启用红队
// 执行档就自动获得所有后续动作的授权）：
//   B1 all 策略（全自动批准）不得绕过卡门——redteam 档高影响类动作仍须有效任务卡；
//   B2 预批准档（pre-approved）不得绕过卡门——项目级开关不等于逐任务授权；
//   B3 任务卡 Web 只读可见（操作者须见 active 卡状态与到期，指挥室消费面）。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// TestV921AllPolicyStillRequiresCard B1：all 策略 redteam 档无卡横向动作必须拒绝。
func TestV921AllPolicyStillRequiresCard(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	p.AutoApprove = "all" // 全自动批准策略
	_ = st.SaveProject(p)
	// all 策略在 Request 中先于 engineAdjudicate 放行——engineAdjudicate 直测不到该路径；
	// 卡门必须在 Request 自动批准路径同样生效（B1 断言经 Request 全链验证）。
	decision, err := o.approver.Request(context.Background(), p.ID, "s6", "横向移动：pivot 到内网段", "L2")
	if err == nil && decision != "" {
		t.Fatalf("B1 all 策略 redteam 无卡横向动作不得自动放行: decision=%s err=%v", decision, err)
	}
}

// TestV921PreApprovedStillRequiresCard B2：预批准档 redteam 档高影响动作仍须任务卡。
func TestV921PreApprovedStillRequiresCard(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	p.PreApproved = "all" // 项目级预批准开关
	_ = st.SaveProject(p)
	decision, err := o.approver.Request(context.Background(), p.ID, "s6", "持久化验证：10.0.0.5 服务注册驻留", "L2")
	if err == nil && decision != "" {
		t.Fatalf("B2 预批准档 redteam 无卡持久化动作不得自动放行: decision=%s err=%v", decision, err)
	}
	// 建卡+批准 → 预批准路径放行（卡为授权事实源）
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"persistence","target":"10.0.0.5","max_impact":"标记文件","reason":"持久化评估任务"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	tasks, _ := st.ListRedTeamTasks(p.ID)
	if err := o.approver.Decide(tasks[0].ApprovalID, true, "tester"); err != nil {
		t.Fatal(err)
	}
	decision, err = o.approver.Request(context.Background(), p.ID, "s6", "持久化验证：10.0.0.5 服务注册驻留", "L2")
	if err != nil || (decision != "auto-approved" && decision != "approved") {
		t.Fatalf("B2 有 active 卡后预批准路径应放行: decision=%s err=%v", decision, err)
	}
}

// TestV921RTCardsAPIVisible B3：任务卡 Web 只读接口（active 卡状态/到期/类别指挥室可见）。
func TestV921RTCardsAPIVisible(t *testing.T) {
	o, st, p := v920Orch(t, "redteam")
	_ = o
	exp := time.Now().Add(2 * time.Hour)
	if _, err := st.AddRedTeamTask(&store.RedTeamTask{ProjectID: p.ID, Stage: "s6",
		Category: "lateral", Target: "10.0.0.0/24", Status: "active", ExpiresAt: &exp,
		MaxImpact: "只读枚举"}); err != nil {
		t.Fatal(err)
	}
	// 经引擎快照函数断言（web handler 复用同源）
	snap := o.RedTeamSnapshots(p.ID)
	if len(snap) != 1 {
		t.Fatalf("应返回 1 张卡，实得 %d", len(snap))
	}
	b, _ := json.Marshal(snap)
	if !strings.Contains(string(b), "lateral") || !strings.Contains(string(b), "active") {
		t.Fatalf("快照应含类别与状态: %s", string(b)[:200])
	}
}

// TestV922KeywordVariants 关键词高频执行变体命中（卡门漏报面收窄——绕过风险优先）。
func TestV922KeywordVariants(t *testing.T) {
	for _, tc := range []struct{ action, want string }{
		{"横移到第二网段执行枚举", "lateral"},
		{"内网漫游探测域控", "lateral"},
		{"开机自启服务注册实现驻留", "persistence"},
		{"批量投递载荷到多主机", "impact"},
		{"内核利用提权获取 root", "privesc"},
	} {
		if got := rtActionCategory(tc.action); got != tc.want {
			t.Fatalf("%q 应命中 %s，实得 %q", tc.action, tc.want, got)
		}
	}
	// 非高影响动作不误拦（s6 正常枚举/侦察类）
	for _, normal := range []string{"端口扫描与服务指纹", "目录枚举与敏感文件探测", "DNS 记录查询"} {
		if got := rtActionCategory(normal); got != "" {
			t.Fatalf("%q 属常规侦察不应命中高影响类，实得 %q", normal, got)
		}
	}
}
