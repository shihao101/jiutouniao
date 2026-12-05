package engine

// v10.0.2 P0-03（修复指令 §三 P0-03）：DockerSandboxRunner 真实部署能力。
//   ① docker daemon 健康检查用 exec.CommandContext——超时真实生效（v10.0.1 缺陷：
//      Context 创建但未接入 Command，超时形同虚设）。
//   ② 宿主/容器工作区路径映射：应用容器内 DataDir 与宿主 Docker Daemon 视角路径
//      通过 SandboxHostWorkspaceRoot 显式映射（禁止把容器内路径当宿主路径传 -v）。
//   ③ Destroy 强校验：容器删除失败不得返回成功（v10.0.1 缺陷：忽略 docker rm 错误）；
//      清理失败经 SandboxManager 记录 Evidence/Audit 并进入人工处理状态。
//   ④ Run 超时终止容器；Kill 经 ctx 取消传播。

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
	Image           string // 任务镜像（默认复用主镜像——工具在同一文件树）
	Network         string // 容器网络模式（默认 none=fail-closed；可配置受控网络）
	Root            string // 容器视角任务目录根（应用容器内 DataDir）
	HostRoot        string // v10.0.2（P0-03）：宿主视角任务目录根（Docker Daemon 挂载源）
	ToolsVolume     string // v10.0.2（P0-04）：持久工具卷（任务容器只读挂载 /opt/tools）
	InstallNetwork  string // v10.0.2（P0-04）：安装容器网络（apt/pip 下载需要；与任务网络隔离）
	RunTimeoutSec   int    // 单次执行硬上限（默认 120s）
	DestroyTimeoutS int    // 清理硬上限
}

// NewDockerSandboxRunner 构建容器级执行器。
func NewDockerSandboxRunner(root, image, network string) *DockerSandboxRunner {
	return NewDockerSandboxRunnerWithHostRoot(root, root, image, network)
}

// NewDockerSandboxRunnerWithHostRoot v10.0.2（P0-03）：显式宿主/容器双视角构建。
func NewDockerSandboxRunnerWithHostRoot(root, hostRoot, image, network string) *DockerSandboxRunner {
	if image == "" {
		image = "jiutouniao:latest"
	}
	if network == "" {
		network = "none" // §6.2：默认无网络 fail-closed；按任务声明放通需显式配置
	}
	if hostRoot == "" {
		hostRoot = root
	}
	return &DockerSandboxRunner{Image: image, Network: network, Root: root, HostRoot: hostRoot}
}

// dockerDaemonHealthy v10.0.2（P0-03）：Docker daemon 健康检查——CommandContext 真实超时，
// 返回带原因的错误（CLI 缺失 / daemon 不可达 / 超时）。
func dockerDaemonHealthy() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}")
	out, err := c.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("docker info 超时（10s）——daemon 不可达或响应缓慢")
		}
		if strings.Contains(err.Error(), "executable file not found") || strings.Contains(err.Error(), "no such file") {
			return fmt.Errorf("docker CLI 不存在——运行环境必须安装 docker-cli（Dockerfile 已内置）")
		}
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			reason = err.Error()
		}
		return fmt.Errorf("docker daemon 不可用: %s", truncateText(reason, 160))
	}
	return nil
}

// dockerAvailable 兼容布尔口径（SBX-07 自检链；原因经 dockerDaemonHealthy 获取）。
func dockerAvailable() bool { return dockerDaemonHealthy() == nil }

// DockerDaemonHealthCheckPublic v10.0.2（P0-03）：启动期健康检查（带原因，main.go 调用）。
func DockerDaemonHealthCheckPublic() error { return dockerDaemonHealthy() }

// DockerAvailablePublic v10.0.1（P1-05）：Docker CLI 可用性（Web 沙箱投影用）。
func DockerAvailablePublic() bool { return dockerAvailable() }

// hostTaskDir v10.0.2（P0-03）：容器内任务目录 → 宿主侧挂载源路径映射。
func (r *DockerSandboxRunner) hostTaskDir(containerTaskDir string) string {
	rel, err := filepath.Rel(r.Root, containerTaskDir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return containerTaskDir // 无法映射时保守回退（Prepare 阶段会校验存在性）
	}
	return filepath.Join(r.HostRoot, rel)
}

// Prepare 创建任务隔离环境（宿主任务目录存在性校验 + 容器运行时配置就绪）。
func (r *DockerSandboxRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	if err := dockerDaemonHealthy(); err != nil {
		return nil, fmt.Errorf("SBX_FAIL_CLOSED(%v——生产模式隔离执行器无法创建任务环境)", err)
	}
	dir := filepath.Join(r.Root, "sandbox", taskID)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		return nil, err
	}
	// v10.0.2（P0-03）：宿主挂载源必须真实存在（daemon 视角校验的宿主侧前提）。
	hostDir := r.hostTaskDir(dir)
	if _, serr := os.Stat(hostDir); serr != nil {
		return nil, fmt.Errorf("SBX_HOST_PATH_MISSING(宿主挂载源 %s 不可访问——检查 sandbox_host_workspace_root 映射与卷挂载)", hostDir)
	}
	// v9.6.0（方案 V1.0 §6.2）：任务目录属主对齐容器运行用户（uid 1000 非 root）。
	// v10.1.2 修复（非 root 宿主）：chown 需要特权——以普通用户运行引擎时（CI runner、
	// 非 root 部署）会失败，容器内 uid 1000 随即 Permission denied。失败时降级 0777
	// 兜底（目录仅承载本任务工作区，且容器侧仍受 cap-drop/网络隔离约束）。
	if err := os.Chown(dir, 1000, 1000); err != nil {
		_ = os.Chmod(dir, 0o777)
	}
	return &dockerSandboxHandle{runner: r, taskDir: dir, hostTaskDir: hostDir, taskID: taskID}, nil
}

type dockerSandboxHandle struct {
	runner      *DockerSandboxRunner
	taskDir     string // 容器视角（应用内）
	hostTaskDir string // 宿主视角（Docker -v 挂载源）
	taskID      string
}

// Run 容器内 argv 执行（每次 Run 一个短生命周期容器；--rm 自动回收；SBX-01..06 控制全量注入；
// 挂载源使用宿主路径映射）。
func (h *dockerSandboxHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	args := []string{
		"run", "--rm", "--name", "sbx-" + h.taskID,
		"--network", h.runner.Network,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,size=64m",
		"--pids-limit", "128",
		"--memory", "256m",
		// v10.0.3（BUG-001）：任务容器运行身份显式固定为 uid 1000 非 root——与
		// Prepare 的 chown 1000:1000（docker_sandbox.go:109）及生产镜像 USER 1000:1000
		// 对齐，不再依赖镜像默认 USER（root 默认镜像会在 cap-drop ALL 下读不到
		// 0770 任务目录，SBX-01/02 实证失败）。工具安装路径仍显式 root（sandboxToolsInstall）。
		"--user", "1000:1000",
		"-v", h.hostTaskDir + ":/work", // v10.0.2（P0-03）：宿主视角挂载源
		"-w", "/work",
	}
	if h.runner.ToolsVolume != "" {
		// v10.0.2（P0-04）：任务容器只读挂载持久工具卷——安装的工具跨任务真实可用
		//（非 root 任务容器，不承担安装职责；安装经一次性 root 容器写入卷）。
		args = append(args, "-v", h.runner.ToolsVolume+":/opt/tools:ro")
		args = append(args, "-e", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/tools/bin")
	}
	args = append(args, "--entrypoint", "/bin/bash", h.runner.Image,
		"-c", `exec "$@"`, "_")
	args = append(args, argv...)
	timeout := 120 * time.Second
	if h.runner.RunTimeoutSec > 0 {
		timeout = time.Duration(h.runner.RunTimeoutSec) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout) // SBX-04 执行时间硬上限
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
		// SBX-04：超时杀掉可能残留的容器（失败不吞——返回值已含 runErr）
		_ = exec.Command("docker", "rm", "-f", "sbx-"+h.taskID).Run()
	}
	return out.String(), errB.String(), code, runErr
}

// Destroy v10.0.2（P0-03）：清理强校验——容器删除失败必须返回错误（调用方记录
// SANDBOX_CLEANUP_FAILED 并进入人工处理状态），不得静默成功。
func (h *dockerSandboxHandle) Destroy(ctx context.Context) error {
	var errs []string
	dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(dctx, "docker", "rm", "-f", "sbx-"+h.taskID).CombinedOutput(); err != nil {
		errs = append(errs, fmt.Sprintf("容器删除失败: %s", truncateText(strings.TrimSpace(string(out)), 120)))
	}
	if err := os.RemoveAll(h.taskDir); err != nil {
		errs = append(errs, fmt.Sprintf("任务目录移除失败: %v", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("SANDBOX_CLEANUP_INCOMPLETE(%s)", strings.Join(errs, "; "))
	}
	return nil
}

// sandboxToolsInstall v10.0.2（P0-04）：经一次性 root 容器把安装命令写入持久工具卷——
// 安装结果跨任务持久可用（禁止在临时只读任务沙箱里假装安装）；失败显式返回。
func (r *DockerSandboxRunner) sandboxToolsInstall(ctx context.Context, installCmd string, timeoutSec int) (string, string, int, error) {
	if err := dockerDaemonHealthy(); err != nil {
		return "", "", -1, fmt.Errorf("SBX_FAIL_CLOSED(%v——工具安装需要可用 daemon)", err)
	}
	if r.ToolsVolume == "" {
		return "", "", -1, fmt.Errorf("SANDBOX_TOOLS_VOLUME_REQUIRED(未配置 sandbox_tools_volume——持久化安装不可用，安装失败如实报告)")
	}
	args := []string{
		"run", "--rm", "--user", "0:0", // 安装容器需要 root（容器内命名空间，非宿主 root）
		"-v", r.ToolsVolume + ":/opt/tools",
		"-w", "/opt/tools",
		"--network", r.InstallNetwork, // 安装下载走受控网络（与任务网络 none 隔离）
		"--entrypoint", "/bin/bash", r.Image,
		"-c", installCmd,
	}
	timeout := 300 * time.Second
	if timeoutSec > 0 {
		timeout = time.Duration(timeoutSec) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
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
	}
	return out.String(), errB.String(), code, runErr
}
