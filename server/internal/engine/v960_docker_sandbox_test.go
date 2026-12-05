package engine

// v9.6.0 P0-04 R3 容器级沙箱验收测试（方案 V1.0 §6.5 SBX-01..04/06）：
// 真实 docker 集成测试（docker 不可用时 Skip 并如实标注）。

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dockerSkip(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI 不可用——SBX 容器级验收需 docker 环境")
	}
	c := exec.Command("docker", "info", "--format", "{{.ServerVersion}}")
	if c.Run() != nil {
		t.Skip("docker daemon 不可用")
	}
	// v10.0.1（P0-01）：镜像守卫双模——CI 显式设置 JT_SBX_TEST_IMAGE（构建后强制存在，
	// 缺失即 FAIL，不允许 SKIP 冒充 PASS）；本地开发未设置时按原契约 Skip 并如实标注。
	if img := os.Getenv("JT_SBX_TEST_IMAGE"); img != "" {
		if exec.Command("docker", "image", "inspect", img).Run() != nil {
			t.Fatalf("JT_SBX_TEST_IMAGE=%s 已声明但镜像不存在——CI 镜像构建步骤失效", img)
		}
		return
	}
	if exec.Command("docker", "image", "inspect", sbxTestImage()).Run() != nil {
		t.Skip("jiutouniao:latest 镜像不存在——SBX 容器级验收需先 docker compose build")
	}
}

// sbxTestImage SBX 容器级验收镜像（JT_SBX_TEST_IMAGE 覆盖；CI 用 Dockerfile.sandbox-test 构建）。
func sbxTestImage() string {
	if img := os.Getenv("JT_SBX_TEST_IMAGE"); img != "" {
		return img
	}
	return "jiutouniao:latest"
}

// TestSBX01HostDataInvisible SBX-01：容器读不到宿主敏感路径（仅任务目录可见）。
func TestSBX01HostDataInvisible(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	h, err := r.Prepare(context.Background(), "sbx01", "P-SBX")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Destroy(context.Background())
	// 宿主敏感标记（任务目录之外）
	secret := filepath.Join(root, "secret-marker.txt")
	_ = os.WriteFile(secret, []byte("host-secret"), 0o600)
	stdout, stderr, _, rerr := h.Run(context.Background(), []string{"ls", "/work"})
	if rerr != nil {
		t.Fatalf("容器执行失败: %v stderr=%s", rerr, stderr)
	}
	if strings.Contains(stdout, "secret-marker") {
		t.Fatalf("SBX-01 宿主敏感文件在容器内可见（应仅任务目录）: %s", stdout)
	}
	// /work 只含任务目录内容（空任务目录 → 无宿主泄漏）
	_ = stdout
}

// TestSBX02TaskDirsIsolated SBX-02：任务 A 与任务 B 目录互不可见。
func TestSBX02TaskDirsIsolated(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	hA, _ := r.Prepare(context.Background(), "sbx02a", "P-SBX")
	defer hA.Destroy(context.Background())
	hB, _ := r.Prepare(context.Background(), "sbx02b", "P-SBX")
	defer hB.Destroy(context.Background())
	// A 目录写标记
	if _, _, _, err := hA.Run(context.Background(), []string{"touch", "taskA-marker"}); err != nil {
		t.Fatal(err)
	}
	// B 容器内看不到 A 的标记
	stdout, _, _, _ := hB.Run(context.Background(), []string{"ls", "/work"})
	if strings.Contains(stdout, "taskA-marker") {
		t.Fatalf("SBX-02 跨任务目录隔离失效: %s", stdout)
	}
}

// TestSBX03CapabilityDrop SBX-03：cap-drop ALL 后提权操作失败。
func TestSBX03CapabilityDrop(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	h, _ := r.Prepare(context.Background(), "sbx03", "P-SBX")
	defer h.Destroy(context.Background())
	// mknod 需要 CAP_MKNOD——cap-drop ALL 后必须失败
	_, _, code, _ := h.Run(context.Background(), []string{"mknod", "/tmp/dev-test", "c", "1", "3"})
	if code == 0 {
		t.Fatal("SBX-03 cap-drop ALL 后 mknod 应失败（capability 裁剪失效）")
	}
}

// TestSBX04TimeoutKillsContainer SBX-04：ctx 超时终止（容器不残留）。
func TestSBX04TimeoutKillsContainer(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	h, _ := r.Prepare(context.Background(), "sbx04", "P-SBX")
	defer h.Destroy(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, _, _, _ = h.Run(ctx, []string{"sleep", "60"})
	if time.Since(start) > 10*time.Second {
		t.Fatal("SBX-04 超时应及时终止（3s ctx + 容器级硬上限）")
	}
}

// TestSBX06NetworkBlocked SBX-06：network none 下外联被阻断。
func TestSBX06NetworkBlocked(t *testing.T) {
	dockerSkip(t)
	root := t.TempDir()
	r := NewDockerSandboxRunner(root, sbxTestImage(), "none")
	h, _ := r.Prepare(context.Background(), "sbx06", "P-SBX")
	defer h.Destroy(context.Background())
	// 容器内无网络工具时用 python（主镜像含 python3）
	stdout, stderr, code, _ := h.Run(context.Background(), []string{
		"python3", "-c",
		"import socket\ntry:\n    socket.create_connection(('93.184.216.34', 80), timeout=3)\n    print('NET-OK')\nexcept Exception:\n    print('NET-BLOCKED')"})
	combined := stdout + stderr
	if strings.Contains(combined, "NET-OK") {
		t.Fatalf("SBX-06 network none 下外联应被阻断: %s", combined)
	}
	if !strings.Contains(combined, "NET-BLOCKED") && code == 0 && !strings.Contains(combined, "Error") {
		t.Fatalf("SBX-06 应有阻断证据: %s", combined)
	}
}

