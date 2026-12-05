package engine

// v10.0.2 P0-04（修复指令测试矩阵 T11）：install_tool 持久化回归——
// 安装命令经一次性 root 容器写入持久卷 → 后续任务容器真实可读（跨任务持久可用）。

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestT11_ToolsVolumePersistence(t *testing.T) {
	if dockerDaemonHealthy() != nil {
		t.Skip("docker daemon 不可用——持久卷验收需真实 daemon")
	}
	vol := "jt-sbx-test-t11-vol"
	_ = exec.Command("docker", "volume", "create", vol).Run()
	t.Cleanup(func() { _ = exec.Command("docker", "volume", "rm", vol).Run() })

	// 测试镜像（Dockerfile.sandbox-test：bash/coreutils）
	if out, err := exec.Command("docker", "image", "inspect", "jt-sbx-test:latest").CombinedOutput(); err != nil {
		_ = exec.Command("docker", "build", "-f", "../../Dockerfile.sandbox-test", "-t", "jt-sbx-test:latest", "..").Run()
		if exec.Command("docker", "image", "inspect", "jt-sbx-test:latest").Run() != nil {
			t.Skipf("测试镜像不可用: %s", strings.TrimSpace(string(out)))
		}
	}

	r := NewDockerSandboxRunnerWithHostRoot("/tmp/sbx-t11", "", "jt-sbx-test:latest", "none")
	r.ToolsVolume = vol
	r.InstallNetwork = "none"

	// ① 安装：root 容器写工具进卷
	so, se, code, ierr := r.sandboxToolsInstall(context.Background(),
		"mkdir -p bin && printf 'tool-t11-ok' > bin/tool-t11 && chmod +x bin/tool-t11", 60)
	if ierr != nil || code != 0 {
		t.Fatalf("T11 安装应成功: code=%d err=%v stdout=%s stderr=%s", code, ierr, so, se)
	}
	// ② 后续任务容器（非 root，只读挂载卷）真实读回
	h, perr := r.Prepare(context.Background(), "T11-task", "P-T11")
	if perr != nil {
		t.Fatal(perr)
	}
	defer h.Destroy(context.Background())
	stdout, _, code2, rerr := h.Run(context.Background(), []string{"cat", "/opt/tools/bin/tool-t11"})
	if rerr != nil || code2 != 0 {
		t.Fatalf("T11 任务容器读回失败: code=%d err=%v", code2, rerr)
	}
	if !strings.Contains(stdout, "tool-t11-ok") {
		t.Fatalf("T11 安装结果必须跨任务持久可用，实得 %q", stdout)
	}
	_ = time.Now
}
