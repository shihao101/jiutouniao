package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 R7（三视角审计·红队 B2）：write_file 通道纳入审批与治理——
// 非交付物扩展名或 webshell 特征内容：profileGate 写禁则照用 + 审批建单留痕
// （webshell 特征升 L2：redteam 逐项审批留痕、production_safe fail-closed）。
func TestV820R7WriteFileGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-R7", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)

	// PHP 后门内容：production_safe 执行档写禁则确定性拦截（原通道完全免审）
	got := o.dispatch(testCtx(), p, "s4", mkCall("write_file", `{"path":"shell.php","content":"<?php eval($_POST[0]);?>"}`))
	if !(strings.Contains(got, "production_safe") || strings.Contains(got, "拦截")) {
		t.Fatalf("webshell 内容应被执行档写禁则拦截: %s", got)
	}
	// 交付物照常写入（报告正文提及 webshell 字样不拦——内容特征而非关键词连坐）
	got2 := o.dispatch(testCtx(), p, "s4", mkCall("write_file", `{"path":"deliverables/s4-漏洞清单.md","content":"# 漏洞清单\n\n检测结论：未发现 webshell 植入痕迹"}`))
	if !strings.Contains(got2, "已写入") {
		t.Fatalf("交付物应照常写入: %s", got2)
	}
	// 纯函数口径
	if !writeFileNeedsGate("shell.php", "<?php echo 1;?>") {
		t.Fatal("非交付物扩展名应进门")
	}
	if writeFileNeedsGate("deliverables/x.md", "正文") {
		t.Fatal("交付物扩展名免门")
	}
	if !writeFileNeedsGate("helper.md", "eval($_POST[1])") {
		t.Fatal("交付物扩展名但含后门特征应进门")
	}
}
