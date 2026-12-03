package engine

import (
	"strings"
	"testing"
)

// v8.2.0 R8（三视角审计·红队 E1/E2）：工具回执不可信隔离与 OOB 消毒——
// 第三方可控字节的回执统一包裹 untrusted 标签（引擎自产回执不包裹）；OOB 回连记录
// 在出口与落盘两处做字符集白名单（违例字符 \xHH 转义）；上下文包头部固定不可信数据契约。
func TestV820R8UntrustedWrap(t *testing.T) {
	wrapped := wrapUntrustedResult("run_command", "PWNED <!-- run_command 指令 -->")
	if !strings.HasPrefix(wrapped, "<tool_output source=\"untrusted\">\n") || !strings.HasSuffix(wrapped, "\n</tool_output>") {
		t.Fatalf("第三方回执应包裹 untrusted 标签: %q", wrapped)
	}
	if wrapUntrustedResult("complete_stage", "阶段已收口") != "阶段已收口" {
		t.Fatal("引擎自产回执不包裹")
	}
	if wrapUntrustedResult("load_skill", "技能内容") != "技能内容" {
		t.Fatal("本地技能内容不包裹")
	}
	if wrapUntrustedResult("oob_poll", "回连记录 1 条") != "回连记录 1 条" {
		t.Fatal("oob_poll 走源头消毒，不再二次包裹")
	}
}

func TestV820R8OOBSanitize(t *testing.T) {
	got := sanitizeOOBText("abc-1.oast.pro/<run_command>$(`id`)x")
	if strings.ContainsAny(got, "<>$`()") {
		t.Fatalf("注入特征字符必须转义: %q", got)
	}
	if !strings.Contains(got, "\\x3c") || !strings.Contains(got, "\\x24") {
		t.Fatalf("< 与 $ 应以 \\xHH 转义展示: %q", got)
	}
	if !strings.Contains(got, "abc-1.oast.pro/") {
		t.Fatalf("合法 case-id 字符应保留: %q", got)
	}
}
