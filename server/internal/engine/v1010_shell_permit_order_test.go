package engine

import (
	"os"
	"strings"
	"testing"
)

// BUG-V101-003 回归（v10.1.0 全流程验证，历史 BUG-CAND-03）：
// shell_open/shell_write 内联通道的治理顺序必须与 run_command 一致——
// 先 ValidateAndConsumePermit（授权原子消费）、后 ConsumeRTCardForExecution（配额消费）。
// 原缺陷：先消费红队卡、后校验 Permit——Permit 失败时卡配额白烧（不可退）。
// 本测试与 execution_audit_test.go 同口径（源码级治理断言）。
func TestV1010ShellChannelPermitBeforeRTCard(t *testing.T) {
	raw, err := os.ReadFile("orchestrator.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	// 提取 dispatch 函数体（内联通道所在函数）
	start := strings.Index(src, "func (o *Orchestrator) dispatch(")
	if start == -1 {
		t.Fatal("dispatch 函数未找到")
	}
	end := strings.Index(src[start:], "\nfunc ")
	if end == -1 {
		end = len(src) - start
	}
	body := src[start : start+end]

	for _, channel := range []string{"shell_open", "shell_write"} {
		chStart := strings.Index(body, "case \""+channel+"\":")
		if chStart == -1 {
			t.Fatalf("通道 %s 未找到", channel)
		}
		// 通道体到下一个 case 为止
		chEnd := strings.Index(body[chStart+1:], "\n\tcase ")
		if chEnd == -1 {
			chEnd = len(body) - chStart
		}
		seg := body[chStart : chStart+1+chEnd]
		permitIdx := strings.Index(seg, "ValidateAndConsumePermit(")
		rtIdx := strings.Index(seg, "ConsumeRTCardForExecution(")
		if permitIdx == -1 {
			t.Errorf("通道 %s 缺少 ValidateAndConsumePermit", channel)
			continue
		}
		if rtIdx == -1 {
			t.Errorf("通道 %s 缺少 ConsumeRTCardForExecution", channel)
			continue
		}
		if rtIdx < permitIdx {
			t.Errorf("通道 %s 治理顺序错误：红队卡在 Permit 之前消费（Permit 失败将白烧卡配额）——BUG-V101-003 回归失败", channel)
		}
	}
}

// BUG-V101-006 回归（历史 BUG-CAND-04）：write_file 门控写入必须走
// ActionRequest+Permit 口径（RequestAction 签发 + ValidateAndConsumePermit 原子消费），
// 不得回退遗留 approver.Request（无 Permit 绑定）。
func TestV1010WriteFilePermitBinding(t *testing.T) {
	raw, err := os.ReadFile("orchestrator.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	ws := strings.Index(src, "case \"write_file\":")
	if ws == -1 {
		t.Fatal("write_file case 未找到")
	}
	we := strings.Index(src[ws+1:], "\n\tcase ")
	if we == -1 {
		we = len(src) - ws
	}
	seg := src[ws : ws+1+we]
	if strings.Contains(seg, "o.approver.Request(ctx, p.ID, stageID,") {
		t.Errorf("write_file 仍使用遗留 approver.Request（无 Permit 绑定）——BUG-V101-006 回归失败")
	}
	if !strings.Contains(seg, "RequestAction(") {
		t.Errorf("write_file 缺少 RequestAction 签发")
	}
	if !strings.Contains(seg, "ValidateAndConsumePermit(") {
		t.Errorf("write_file 缺少 ValidateAndConsumePermit 原子消费")
	}
}
