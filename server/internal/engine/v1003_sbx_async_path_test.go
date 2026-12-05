package engine

// v10.0.3（BUG-006）回归：异步沙箱 job 状态目录必须随配置 DataDir 绝对定位——
// 原相对路径 projects/... 在自定义 data_dir（非 cwd/projects）部署下把 job 文件
// 写到进程 cwd 之外，poll_async 永远「未知 job id」。还原方式：将 sbxAsyncSandboxRun
// 的 asyncDir 改回 filepath.Join("projects", ...)，本测试即抓出。

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

func TestV1003_SbxAsyncJobUnderDataDir(t *testing.T) {
	dir := t.TempDir() // 自定义 data_dir（非 cwd/projects）
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := tools.NewExecutor(filepath.Join(dir, "ws"), 4, 64*1024, func() struct {
		Forbidden, HighRisk, MedRisk, ReadOnly, Sensitive []string
	} { f, h, m, r, se := config.DefaultGuard(); return struct {
		Forbidden, HighRisk, MedRisk, ReadOnly, Sensitive []string
	}{f, h, m, r, se} }())
	if err != nil {
		t.Fatal(err)
	}
	o := &Orchestrator{
		store: st, exec: exec, bus: events.NewBus(),
		cfg:     &config.Config{DataDir: dir},
		heads:   map[string]*Head{},
		running: map[string]context.CancelFunc{}, tokens: map[string]int64{},
		inputs: map[string][]string{}, loops: map[string][]string{},
		liveP: map[string]*store.Project{}, projModel: map[string]string{},
		batchStats: map[string]*batchBudgetState{}, modelWarn: map[string]bool{},
	}
	p, err := o.CreateProject(&store.Project{ROEAcknowledgedAt: "2026-01-01T00:00:00Z",
		Name: "BUG006", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	jobID, rerr := o.sbxAsyncSandboxRun(p, "s2", "echo bug006-probe", tools.L0ReadOnly, "test", 30)
	// 未装配沙箱时 fail-safe 返回 SANDBOX_NOT_ASSEMBLED——落位断言照常执行（同步写文件在守卫前完成）
	if rerr != nil && !strings.Contains(rerr.Error(), "SANDBOX_NOT_ASSEMBLED") {
		t.Fatalf("sbxAsyncSandboxRun: %v", rerr)
	}
	if jobID == "" {
		t.Fatal("job id 为空")
	}
	// ① job 文件必须落在 <data_dir>/<pid>/.async/
	jobPath := filepath.Join(dir, p.ID, ".async", "job-"+jobID+".json")
	if _, err := os.Stat(jobPath); err != nil {
		t.Fatalf("job 文件未随 DataDir 落位: %s (%v)（BUG-006 回归失败）", jobPath, err)
	}
	// ② 不得出现在进程 cwd 的相对 projects/ 下
	if cwd, _ := os.Getwd(); cwd != dir {
		if _, err := os.Stat(filepath.Join(cwd, "projects", p.ID, ".async", "job-"+jobID+".json")); err == nil {
			t.Fatal("job 文件泄漏到相对 projects/ 路径（BUG-006 回归失败）")
		}
	}
	// ③ 等待 job 终态（本地执行器未装配沙箱时 sbxAsyncSandboxRun 属沙箱分支——
	//    生产才启用；此处若无 sandbox runner，则跳过容器断言，仅校验落位）
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(jobPath)
		if err == nil && strings.Contains(string(raw), `"state":"`) {
			if !strings.Contains(string(raw), `"state":"running"`) {
				break // 终态（finished/failed/cancelled）
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	raw, _ := os.ReadFile(jobPath)
	t.Logf("job final: %s", string(raw))
}
