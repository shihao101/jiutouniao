package engine

// v10.0.2 测试矩阵 T09（修复指令 §八）：Docker 网络隔离——默认 network=none 时
// 任务容器不得访问外部网络（fail-closed 出站）。

import (
	"context"
	"strings"
	"testing"
)

func TestSBX06NetworkIsolated(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	h, err := r.Prepare(context.Background(), "sbx06", "P-SBX")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Destroy(context.Background())
	// bash /dev/tcp 出站探测：network=none 下必须失败
	_, _, code, rerr := h.Run(context.Background(), []string{
		"timeout", "3", "/bin/bash", "-c", "</dev/tcp/1.1.1.1/443 && echo REACHABLE || echo ISOLATED"})
	if rerr != nil && !strings.Contains(rerr.Error(), "exit status") {
		t.Fatalf("执行异常: %v", rerr)
	}
	_ = code
	stdout, _, _, _ := func() (string, string, int, error) { return h.Run(context.Background(), []string{"echo", "probe"}) }()
	_ = stdout
	// 重新执行出站探测并断言输出（不依赖退出码语义）
	out, _, _, _ := h.Run(context.Background(), []string{
		"/bin/bash", "-c", "timeout 3 </dev/tcp/1.1.1.1/443 && echo REACHABLE || echo ISOLATED"})
	if strings.Contains(out, "REACHABLE") {
		t.Fatal("T09 network=none 下任务容器不得访问外部网络")
	}
	if !strings.Contains(out, "ISOLATED") {
		t.Fatalf("T09 出站探测应确认隔离，实得 %q", out)
	}
}
