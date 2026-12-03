package engine

// v9.6.0 P0-04 R3 全量：DockerSandboxRunner 容器级任务隔离执行器（方案 V1.0 §6.2/§6.3/§6.5）：
//   每任务独立容器：只挂载任务工作目录（宿主敏感路径与其它项目数据不可见 SBX-01/02）、
//   cap-drop ALL + no-new-privileges + 只读根文件系统（SBX-03）、network 默认 none
//   （fail-closed，可配置放开 SBX-06）、pids/mem 硬上限（SBX-05）、ctx 超时终止（SBX-04）。
//   通过宿主 docker CLI 驱动（无 SDK 依赖）；argv 数组直传容器（无 shell 字符串拼接）。

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DockerSandboxRunner 容器级隔离执行器（生产模式装配；SBX-07 自检通过的前提）。
type DockerSandboxRunner struct {
	Image   string // 任务镜像（默认复用主镜像——工具在同一文件树）
	Network string // 容器网络模式（默认 none=fail-closed；可配置受控网络）
	Root    string // 任务目录根
}

// NewDockerSandboxRunner 构建容器级执行器。
func NewDockerSandboxRunner(root, image, network string) *DockerSandboxRunner {
	if image == "" {
		image = "jiutouniao:latest"
	}
	if network == "" {
		network = "none" // §6.2：默认无网络 fail-closed；按任务声明放通需显式配置
	}
	return &DockerSandboxRunner{Image: image, Network: network, Root: root}
}

// dockerAvailable docker CLI 可用性（SBX-07 自检链）。
func dockerAvailable() bool {
	c := exec.Command("docker", "info", "--format", "{{.ServerVersion}}")
	ctxT, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.Run() == nil || func() bool { _ = ctxT; return false }()

}

// Prepare 创建任务隔离环境（宿主任务目录 + 容器运行时配置就绪）。
func (r *DockerSandboxRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	if !dockerAvailable() {
		return nil, fmt.Errorf("SBX_FAIL_CLOSED(docker 不可用——生产模式隔离执行器无法创建任务环境)")
	}
	dir := filepath.Join(r.Root, "sandbox", taskID)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		return nil, err
	}
	// v9.6.0（方案 V1.0 §6.2）：任务目录属主对齐容器运行用户（uid 1000 非 root）——
	// 宿主进程属主不同时的写权限保障；非属主进程 chown 失败容忍（组写位兜底）。
	_ = os.Chown(dir, 1000, 1000)
	return &dockerSandboxHandle{runner: r, taskDir: dir, taskID: taskID}, nil
}

type dockerSandboxHandle struct {
	runner  *DockerSandboxRunner
	taskDir string
	taskID  string
}

// Run 容器内 argv 执行（每次 Run 一个短生命周期容器；--rm 自动回收；SBX-01..06 控制全量注入）。
func (h *dockerSandboxHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	args := []string{
		"run", "--rm", "--name", "sbx-" + h.taskID, // v9.7.0（方案 V1.1 §5.3A D5）：稳定容器名——超时/Destroy 清理与创建一致
		"--network", h.runner.Network,         // SBX-06 默认 none
		"--cap-drop", "ALL",                   // SBX-03 能力全裁
		"--security-opt", "no-new-privileges", // SBX-03
		"--read-only",                         // SBX-01/02 根文件系统只读
		"--tmpfs", "/tmp:rw,size=64m",         // 临时目录独立
		"--pids-limit", "128",                 // SBX-05
		"--memory", "256m",                    // SBX-05
		"-v", h.taskDir + ":/work",            // 仅任务工作目录可见（SBX-01/02）
		"-w", "/work",
	}
	// v9.6.0：覆盖镜像 ENTRYPOINT（主镜像入口为应用二进制）——bash exec 模式直传
	// argv 数组（无 shell 字符串拼接；$@ 逐参数透传，方案 §6.3 argv 口径）。
	args = append(args, "--entrypoint", "/bin/bash", h.runner.Image,
		"-c", `exec "$@"`, "_")
	args = append(args, argv...)
	cctx, cancel := context.WithTimeout(ctx, 120*time.Second) // SBX-04 执行时间硬上限
	defer cancel()
	cmd := exec.CommandContext(cctx, "docker", args...)
	var out, errB strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errB
	runErr := cmd.Run()
	code := 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if runErr != nil {
		code = -1
		// SBX-04：超时杀掉可能残留的容器
		_ = exec.Command("docker", "rm", "-f", "sbx-"+h.taskID).Run()
	}
	return out.String(), errB.String(), code, runErr
}

// Destroy 清理（容器 --rm 自动回收；任务目录移除）。
func (h *dockerSandboxHandle) Destroy(ctx context.Context) error {
	_ = exec.Command("docker", "rm", "-f", "sbx-"+h.taskID).Run()
	return os.RemoveAll(h.taskDir)
}
