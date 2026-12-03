package engine

// v9.5.0 P0-04 切片：LocalSandboxRunner 进程级隔离实现（方案 V1.0 §6.4 R3 第二步）：
// 每任务独立工作目录（隔离产物）、argv 数组执行（避免 shell 字符串拼接，§6.3）、
// 超时硬上限、Destroy 清理任务目录。OS 级强隔离（容器/网络/能力裁剪，SBX-01..03/06）
// 属 R3 全量工作包——本实现为渐进迁移起点，生产模式 sandbox_required=true 时
// 必须选择容器级 Runner（SBX-07 自检承载）。

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// LocalSandboxRunner 进程级隔离执行器（开发/渐进迁移口径）。
type LocalSandboxRunner struct {
	Root string // 任务目录根（工作区下 sandbox/ 子树）
}

// NewLocalSandboxRunner 构建本地隔离执行器。
func NewLocalSandboxRunner(root string) *LocalSandboxRunner {
	return &LocalSandboxRunner{Root: root}
}

type localSandboxHandle struct {
	taskDir string
	mu      sync.Mutex
	dead    bool
}

// Prepare 创建任务隔离目录（短生命周期环境）。
func (r *LocalSandboxRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	dir := filepath.Join(r.Root, "sandbox", taskID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &localSandboxHandle{taskDir: dir}, nil
}

// Run argv 数组执行（timeout 硬上限 60s；cwd=任务目录）。
func (h *localSandboxHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	h.mu.Lock()
	if h.dead {
		h.mu.Unlock()
		return "", "", -1, context.Canceled
	}
	h.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Dir = h.taskDir
	var stdout, stderr stringsBuilder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		code = -1
	}
	return stdout.String(), stderr.String(), code, err
}

// Destroy 清理任务目录（确认无残留产物）。
func (h *localSandboxHandle) Destroy(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dead = true
	return os.RemoveAll(h.taskDir)
}

// dirFiles 测试辅助：列出任务目录文件。
func (h *localSandboxHandle) dirFiles() []string {
	entries, err := os.ReadDir(h.taskDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// stringsBuilder 最小字符串累积器（避免额外 import 冲突）。
type stringsBuilder struct{ b []byte }

func (s *stringsBuilder) Write(p []byte) (int, error) {
	s.b = append(s.b, p...)
	return len(p), nil
}

func (s *stringsBuilder) String() string { return string(s.b) }
