package engine

// v10.0.2 T05（修复指令 P0-02）：执行入口治理静态审计——扫描生产源码全部真实
// Executor 调用点，逐一确认存在治理入口标记（Permit 签发/消费）。不能只靠人工检查。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestT05_ExecutorCallSitesGoverned T05：Executor 调用点治理审计。
func TestT05_ExecutorCallSitesGoverned(t *testing.T) {
	// 允许无直接治理标记的文件（其调用点由上游治理入口保证，形成闭环）：
	//   sandbox_manager.go = 统一执行器层本身（所有调用方均经 RequestAction+消费），
	//   task_graph.go / orchestrator.go 的调度框架不直接执行外部命令。
	allowNoDirectGate := map[string]string{
		"sandbox_manager.go": "统一执行器层（调用方全部经治理入口）",
		"task_graph.go":      "纯任务图逻辑（不执行外部命令）",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	invoking := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, rerr := os.ReadFile(f)
		if rerr != nil {
			t.Fatal(rerr)
		}
		src := string(raw)
		for _, marker := range []string{"o.exec.Run(", "o.exec.StartAsync(", "o.exec.StartShell(", "o.exec.WriteShell(", "o.sandboxedExec(", "h.Run("} {
			if strings.Contains(src, marker) {
				invoking[f] = true
			}
		}
	}
	for f := range invoking {
		raw, _ := os.ReadFile(f)
		src := string(raw)
		governed := strings.Contains(src, "RequestAction(") || strings.Contains(src, "ValidateAndConsumePermit(")
		if _, ok := allowNoDirectGate[filepath.Base(f)]; ok && !governed {
			continue // 白名单：执行器层/纯逻辑层
		}
		if !governed {
			t.Errorf("T05 %s 含真实执行调用但无治理入口标记（RequestAction/ValidateAndConsumePermit）——绕过统一 PEP", f)
		}
	}
	if len(invoking) == 0 {
		t.Fatal("T05 审计扫描未找到任何执行调用点——扫描器失效")
	}

	// v10.0.2 复验强化：受控执行通道函数体级断言——每个通道函数必须包含
	// RequestAction（Permit 签发）+ ValidateAndConsumePermit（执行前消费）。
	channels := map[string]string{
		"toolRunCommand":   "run_command",
		"toolRunAsync":     "run_async",
		"toolRunBatch":     "run_batch",
		"toolInstallTool":  "install_tool",
	}
	// cred_command 为委托型通道（治理完整继承自 toolRunCommand——T05-GOVERNED 标记断言）
	delegates := map[string]string{
		"cred_command": "T05-GOVERNED(cred_command)",
	}
	// dispatch 内联通道（shell_open/shell_write）：T05-GOVERNED 标记 + 邻近治理断言
	inline := map[string]string{
		"shell_open":   "T05-GOVERNED(shell_open)",
		"shell_write":  "T05-GOVERNED(shell_write)",
	}
	orchSrc := ""
	for _, f := range []string{"orchestrator.go", "credentials_tools.go"} {
		raw, _ := os.ReadFile(f)
		orchSrc += string(raw)
	}
	extractFn := func(name string) string {
		start := strings.Index(orchSrc, "func (o *Orchestrator) "+name+"(")
		if start == -1 {
			start = strings.Index(orchSrc, "func "+name+"(")
		}
		if start == -1 {
			return ""
		}
		end := strings.Index(orchSrc[start:], "\nfunc ")
		if end == -1 {
			end = len(orchSrc) - start
		}
		return orchSrc[start : start+end]
	}
	for fn, channel := range channels {
		body := extractFn(fn)
		if body == "" {
			t.Errorf("T05 通道函数 %s 未找到（通道 %s）", fn, channel)
			continue
		}
		if !strings.Contains(body, "RequestAction(") {
			t.Errorf("T05 通道 %s（%s）缺少 RequestAction 签发——无 Permit 受控执行", channel, fn)
		}
		if !strings.Contains(body, "ValidateAndConsumePermit(") {
			t.Errorf("T05 通道 %s（%s）缺少 ValidateAndConsumePermit 消费——授权后直接执行", channel, fn)
		}
		if !strings.Contains(body, "ConsumeRTCardForExecution(") {
			t.Errorf("T05 通道 %s（%s）缺少红队卡执行时配额消费（P1-01）", channel, fn)
		}
	}
	for channel, marker := range delegates {
		if !strings.Contains(orchSrc, marker) {
			t.Errorf("T05 委托通道 %s 缺少治理标记 %s", channel, marker)
		}
	}
	for channel, marker := range inline {
		if !strings.Contains(orchSrc, marker) {
			t.Errorf("T05 内联通道 %s 缺少治理标记 %s", channel, marker)
		}
	}
}
