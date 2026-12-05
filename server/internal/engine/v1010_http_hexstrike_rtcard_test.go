package engine

import (
	"os"
	"strings"
	"testing"
)

// BUG-V101-004 回归（v10.1.0 全流程验证，历史 BUG-CAND-02）：
// http_request / hexstrike_command 通道必须包含红队卡执行时配额消费
// （ConsumeRTCardForExecution）——P1-01 同级口径；缺失即配额旁路。
// 本测试与 execution_audit_test.go 同口径（源码级治理断言）。
func TestV1010HTTPAndHexstrikeConsumeRTCard(t *testing.T) {
	raw, err := os.ReadFile("credentials_tools.go")
	if err != nil {
		t.Fatal(err)
	}
	credSrc := string(raw)

	// http_request：toolHTTPRequest 函数体
	start := strings.Index(credSrc, "func (o *Orchestrator) toolHTTPRequest(")
	if start == -1 {
		t.Fatal("toolHTTPRequest 未找到")
	}
	end := strings.Index(credSrc[start:], "\nfunc ")
	if end == -1 {
		end = len(credSrc) - start
	}
	httpBody := credSrc[start : start+end]
	if !strings.Contains(httpBody, "ConsumeRTCardForExecution(") {
		t.Errorf("http_request 通道缺少 ConsumeRTCardForExecution——BUG-V101-004 回归失败")
	}
	if !strings.Contains(httpBody, "ValidateAndConsumePermit(") {
		t.Errorf("http_request 通道缺少 ValidateAndConsumePermit")
	}

	// hexstrike_command：dispatch 内联 case 段
	raw2, err := os.ReadFile("orchestrator.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw2)
	ds := strings.Index(src, "func (o *Orchestrator) dispatch(")
	if ds == -1 {
		t.Fatal("dispatch 未找到")
	}
	de := strings.Index(src[ds:], "\nfunc ")
	if de == -1 {
		de = len(src) - ds
	}
	disp := src[ds : ds+de]
	hs := strings.Index(disp, "case \"hexstrike_command\":")
	if hs == -1 {
		t.Fatal("dispatch 中未找到 hexstrike_command case")
	}
	segEnd := strings.Index(disp[hs+1:], "\n\tcase ")
	if segEnd == -1 {
		segEnd = len(disp) - hs
	}
	seg := disp[hs : hs+1+segEnd]
	if !strings.Contains(seg, "ConsumeRTCardForExecution(") {
		t.Errorf("hexstrike_command 通道缺少 ConsumeRTCardForExecution——BUG-V101-004 回归失败")
	}
	if !strings.Contains(seg, "ValidateAndConsumePermit(") {
		t.Errorf("hexstrike_command 通道缺少 ValidateAndConsumePermit")
	}
}
