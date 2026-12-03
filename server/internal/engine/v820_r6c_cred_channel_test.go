package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 R6 验收③：run_async 守株待兔循环 / 明文直读——非 cred_command 通道引用
// .jtn-cred 一律拒绝；cred_command 展开命令经 reason 标记放行。
func TestV820R6CredChannelGuard(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-R6C", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)

	if got := o.credChannelGuard("cat .jtn-cred/123", "查看凭据文件"); got == "" {
		t.Fatal("明文直读应拒")
	}
	if got := o.credChannelGuard(`while :; do cat .jtn-cred/* >> loot.txt; sleep 0.2; done`, "后台采集"); got == "" {
		t.Fatal("run_async 守株待兔循环应拒")
	}
	if got := o.credChannelGuard(`curl -s -u "$(cat .jtn-cred/1)" https://t.example.edu.cn/`,
		"认证请求（cred_command 经凭据 CRED-1 注入，密文走临时文件，证据无明文）"); got != "" {
		t.Fatalf("cred_command 展开命令应放行: %s", got)
	}

	// 端到端：dispatch run_command 直读被拦
	got := o.dispatch(testCtx(), p, "s5", mkCall("run_command", `{"command":"cat .jtn-cred/999","reason":"读凭据"}`))
	if !strings.Contains(got, "cred_command") {
		t.Fatalf("端到端直读应被拦并指路 cred_command: %s", got)
	}
	// 开关 off 恢复放行（R6 整体回退）
	off := false
	o.cfg.Guard.CredExfilGuard = &off
	got2 := o.dispatch(testCtx(), p, "s5", mkCall("run_command", `{"command":"cat .jtn-cred/999","reason":"读凭据"}`))
	if strings.Contains(got2, "cred_command 通道") {
		t.Fatalf("R6 off 后通道隔离应关闭: %s", got2)
	}
}
