package engine

// v10.0.1 P0-02（方案 §2.3 R03）统一 SandboxManager 回归测试：
//   W-A run_command 真实进入沙箱：装配 SandboxRunner 后命令经 Prepare/Run/Destroy
//       执行（不再直连 o.exec.Run），Destroy 错误必须留痕。
//   W-B run_async 真异步：沙箱装配时立即返回 JobID（不等待执行完成），job 文件
//       state=running → finished/failed（按真实退出码），产生 Evidence。
//   W-C 生产模式 fail-closed：sandbox_required=true 且 Runner 未装配 → 拒绝执行
//       （不允许 LocalExecutor 静默旁路）。
//   W-D Kill 传播：熔断取消运行中的沙箱异步任务（ctx 取消 → 容器进程终止）。
//   W-E shell/install_tool 统一 Permit：批准即签发 Permit，执行前原子消费。

import (
	"context"
	"fmt"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// sbxMgrFakeRunner 记录生命周期的假 Runner（测试沙箱生命周期语义，非冒充生产执行——
// 生产执行由 DockerSandboxRunner 在部署验证中实测；命名区别于 v961_wiring_test 的旧夹具）。
type sbxMgrFakeRunner struct {
	mu        sync.Mutex
	prepared  []string
	ran       []string
	destroyed []string
	destroyErr error
	runDelay  time.Duration
}

func (f *sbxMgrFakeRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	f.mu.Lock()
	f.prepared = append(f.prepared, taskID)
	f.mu.Unlock()
	return &sbxMgrFakeHandle{r: f, taskID: taskID}, nil
}
func (f *sbxMgrFakeRunner) snapshot() ([]string, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.prepared...), append([]string{}, f.ran...), append([]string{}, f.destroyed...)
}

type sbxMgrFakeHandle struct {
	r      *sbxMgrFakeRunner
	taskID string
}

func (h *sbxMgrFakeHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	if h.r.runDelay > 0 {
		select {
		case <-time.After(h.r.runDelay):
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		}
	}
	cmd := strings.Join(argv, " ")
	h.r.mu.Lock()
	h.r.ran = append(h.r.ran, cmd)
	h.r.mu.Unlock()
	return "sandbox-out:" + cmd, "", 0, nil
}
func (h *sbxMgrFakeHandle) Destroy(ctx context.Context) error {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	h.r.destroyed = append(h.r.destroyed, h.taskID)
	return h.r.destroyErr
}

func v1001SbxOrch(t *testing.T) (*Orchestrator, *store.Store, *store.Project) {
	t.Helper()
	o, st := v48Orchestrator(t)
	o.approver = NewApprover(st, o.bus, "all")
	// 唯一项目 ID：.async job 文件随 cfg.DataDir 落盘（BUG-006 修复后不再依赖 cwd 相对路径）——
	// 复用固定 ID 会读到上轮遗留 job（实证：套件下 W-D 读到上轮 cancelled 假失败）。
	p := &store.Project{ID: fmt.Sprintf("P-SBX10-%d", time.Now().UnixNano()%1000000), Target: "https://t.example.com", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z", Status: "paused"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	o.liveP = map[string]*store.Project{}
	o.liveP[p.ID] = p
	return o, st, p
}

// TestWA_RunCommandViaSandbox W-A：run_command 装配沙箱后经 Prepare/Run/Destroy。
func TestWA_RunCommandViaSandbox(t *testing.T) {
	o, st, p := v1001SbxOrch(t)
	sbx := &sbxMgrFakeRunner{}
	o.SetSandboxRunner(sbx)
	o.heads = v888Heads(t)
	res := o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"echo sbx-wa-ok","reason":"W-A 沙箱接管"}`))
	if !strings.Contains(res, "sbx-wa-ok") {
		t.Fatalf("W-A 命令应执行成功: %s", truncateText(res, 200))
	}
	prepared, ran, destroyed := sbx.snapshot()
	if len(prepared) != 1 || len(destroyed) != 1 {
		t.Fatalf("W-A 生命周期应 Prepare+Destroy 各一次: %+v %+v", prepared, destroyed)
	}
	if len(ran) == 0 || !strings.Contains(ran[0], "echo sbx-wa-ok") {
		t.Fatalf("W-A 命令应经沙箱 Run: %v", ran)
	}
	// Evidence 留痕沙箱通道
	evs, _ := st.ListEvidence(p.ID)
	found := false
	for _, e := range evs {
		if strings.Contains(e.Output, "sandbox=1") || strings.Contains(e.Input, "echo sbx-wa-ok") {
			if strings.Contains(e.Output, "sandbox=1") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("W-A 证据应记录 sandbox=1 执行通道")
	}
}

// TestWA2_DestroyErrorRecorded W-A2：沙箱清理失败必须被发现（Evidence+日志），不得静默。
func TestWA2_DestroyErrorRecorded(t *testing.T) {
	o, st, p := v1001SbxOrch(t)
	sbx := &sbxMgrFakeRunner{destroyErr: context.DeadlineExceeded}
	o.SetSandboxRunner(sbx)
	o.heads = v888Heads(t)
	o.dispatch(context.Background(), p, "s4", mkCall("run_command",
		`{"command":"echo sbx-clean","reason":"清理失败检测"}`))
	evs, _ := st.ListEvidence(p.ID)
	found := false
	for _, e := range evs {
		if strings.Contains(e.Output, "SANDBOX_CLEANUP_FAILED") {
			found = true
		}
	}
	if !found {
		t.Fatal("W-A2 清理失败必须留痕 SANDBOX_CLEANUP_FAILED")
	}
}

// TestWB_RunAsyncTrueAsync W-B：立即返回 JobID；后台完成 state=finished。
func TestWB_RunAsyncTrueAsync(t *testing.T) {
	o, st, p := v1001SbxOrch(t)
	sbx := &sbxMgrFakeRunner{runDelay: 800 * time.Millisecond}
	o.SetSandboxRunner(sbx)
	o.heads = v888Heads(t)
	start := time.Now()
	res := o.dispatch(context.Background(), p, "s4", mkCall("run_async",
		`{"command":"echo sbx-wb-async","reason":"W-B 真异步","timeout":"10"}`))
	elapsed := time.Since(start)
	if !strings.Contains(res, "job=") || !strings.Contains(res, "已启动") {
		t.Fatalf("W-B 应立即返回 JobID: %s", truncateText(res, 200))
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("W-B 同步等待了沙箱执行（%v）——不是真异步", elapsed)
	}
	jobID := ""
	for _, tok := range strings.Split(res, " ") {
		if strings.HasPrefix(tok, "job=") {
			jobID = strings.TrimPrefix(tok, "job=")
		}
	}
	if jobID == "" {
		t.Fatal("W-B 应返回可解析 JobID")
	}
	// 等待后台完成
	deadline := time.Now().Add(8 * time.Second)
	jobFile := filepath.Join(o.cfg.DataDir, p.ID, ".async", "job-"+jobID+".json") // BUG-006 修复后契约：随 DataDir 落位
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(jobFile)
		if err == nil {
			var job map[string]any
			if json.Unmarshal(raw, &job) == nil && job["state"] == "finished" {
				if job["exit_code"].(float64) != 0 {
					t.Fatalf("W-B 退出码应 0: %+v", job)
				}
				// 终态落盘与证据落库是两步（job 先 finished、Evidence 随后写）——
				// 单次检查在慢环境（CI）会漏读。轮询等待证据出现。
				evDeadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(evDeadline) {
					evs, _ := st.ListEvidence(p.ID)
					for _, e := range evs {
						if strings.Contains(e.Input, "sbx-wb-async") {
							return
						}
					}
					time.Sleep(50 * time.Millisecond)
				}
				t.Fatal("W-B 异步沙箱任务必须产生 Evidence")
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("W-B 后台任务未在时限内完成: %s", jobFile)
}

// TestWC_ProdFailClosed W-C：生产模式（sandbox_required）无 Runner → 拒绝执行。
func TestWC_ProdFailClosed(t *testing.T) {
	o, _, p := v1001SbxOrch(t)
	o.cfg.Engine.SandboxRequired = true
	// 未装配 Runner
	res := o.sandboxedExec(context.Background(), p.ID, "t1", "echo hi", 10)
	if res.err == nil || !strings.Contains(res.err.Error(), "SANDBOX_FAIL_CLOSED") {
		t.Fatalf("W-C 生产模式无 Runner 必须 fail-closed: %+v", res)
	}
}

// TestWD_KillCancelsAsyncJobs W-D：Kill 传播取消运行中的沙箱异步任务。
func TestWD_KillCancelsAsyncJobs(t *testing.T) {
	o, _, p := v1001SbxOrch(t)
	sbx := &sbxMgrFakeRunner{runDelay: 3 * time.Second}
	o.SetSandboxRunner(sbx)
	o.heads = v888Heads(t)
	res := o.dispatch(context.Background(), p, "s4", mkCall("run_async",
		`{"command":"sleep 30","reason":"W-D kill 传播","timeout":"30"}`))
	if !strings.Contains(res, "job=") {
		t.Fatalf("W-D 应立即返回: %s", truncateText(res, 120))
	}
	// 熔断传播
	o.Kill(p.ID, "W-D 熔断测试")
	// 取消后 job 文件应尽快置 cancelled（远小于 runDelay=3s），且容器句柄 Destroy 完成
	deadline := time.Now().Add(5 * time.Second)
	jobFile := filepath.Join(o.cfg.DataDir, p.ID, ".async") // BUG-006 修复后契约：随 DataDir 落位
	for time.Now().Before(deadline) {
		ents, _ := os.ReadDir(jobFile)
		for _, en := range ents {
			if !strings.HasSuffix(en.Name(), ".json") {
				continue
			}
			raw, rerr := os.ReadFile(filepath.Join(jobFile, en.Name()))
			if rerr != nil {
				continue
			}
			var job map[string]any
			if json.Unmarshal(raw, &job) == nil && job["state"] == "cancelled" {
				_, _, destroyed := sbx.snapshot()
				if len(destroyed) == 0 {
					t.Fatal("W-D cancelled 但容器未 Destroy")
				}
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("W-D Kill 未传播取消到沙箱异步任务")
}

// TestWE_ShellInstallPermit W-E：shell_open/install_tool 统一 Permit 消费。
func TestWE_ShellInstallPermit(t *testing.T) {
	o, st, p := v1001SbxOrch(t)
	o.heads = v888Heads(t)
	// install_tool：批准即签发 Permit，执行前原子消费（leave permit-gate 审计）
	o.dispatch(context.Background(), p, "s4", mkCall("install_tool",
		`{"name":"zzx9-no-such-tool","purpose":"W-E 安装审计"}`))
	evs, _ := st.ListEvidence(p.ID)
	consumed := false
	for _, e := range evs {
		if e.ApprovedBy == "permit-gate" {
			consumed = true
		}
	}
	if !consumed {
		t.Fatal("W-E install_tool 必须 Permit 原子消费留痕（permit-gate）")
	}
}
