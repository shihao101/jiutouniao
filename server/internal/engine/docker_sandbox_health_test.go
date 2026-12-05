package engine

// v10.0.2 P0-03（修复指令测试矩阵 T07/T10）：Docker daemon 超时与清理失败回归。
//   T07 daemon 超时：不可达 daemon → dockerDaemonHealthy 在超时窗口内返回带原因错误。
//   T10 清理失败：daemon 不可达 → Destroy 必须返回 SANDBOX_CLEANUP_INCOMPLETE（不得静默成功）。

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestT07_DockerDaemonTimeoutReal(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:1") // 不可达地址（连接拒绝）
	start := time.Now()
	err := dockerDaemonHealthy()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("T07 不可达 daemon 必须返回错误")
	}
	if !strings.Contains(err.Error(), "docker") {
		t.Fatalf("T07 错误必须带原因: %v", err)
	}
	if elapsed > 15*time.Second {
		t.Fatalf("T07 健康检查必须在超时窗口内返回，实得 %v", elapsed)
	}
}

func TestT10_DestroyFailureReported(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
	if dockerDaemonHealthy() == nil {
		t.Skip("本机 docker daemon 在指定地址可用——跳过不可达场景")
	}
	r := NewDockerSandboxRunner("/tmp/sbx-t10-nonexistent-root", "jt-sbx-test:latest", "none")
	h := &dockerSandboxHandle{runner: r, taskDir: "/tmp/sbx-t10-nonexistent-root/sandbox/T10",
		hostTaskDir: "/tmp/sbx-t10-nonexistent-root/sandbox/T10", taskID: "T10"}
	err := h.Destroy(context.Background())
	if err == nil {
		t.Fatal("T10 daemon 不可达时 Destroy 必须返回错误（不得静默成功）")
	}
	if !strings.Contains(err.Error(), "SANDBOX_CLEANUP_INCOMPLETE") {
		t.Fatalf("T10 错误必须标记清理未完成: %v", err)
	}
}
