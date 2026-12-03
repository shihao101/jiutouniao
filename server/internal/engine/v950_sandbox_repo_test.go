package engine

// v9.5.0 P0-04/P1-01 切片回归测试（方案 V1.0 §6.4/§8.1）：
//   SBX-08 恢复重授权：sandbox_required 项目恢复（RunStage）重新经沙箱自检与治理门。
//   LocalSandboxRunner 进程级隔离切片：独立任务工作目录 + argv 数组执行 + Destroy 清理。
//   DomainRepository：Endpoint/AuditEvent 规范模型 + 统一读写接口；Gateway.Authorize
//   决策写 AuditEvent（全链路关联 ID：project/task/engine/action）。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestSBX08RecoveryReauthored SBX-08：生产模式恢复重新经沙箱自检（不复用旧许可）。
func TestSBX08RecoveryReauthored(t *testing.T) {
	o, st, p := v940EngOrch(t)
	o.heads = v888Heads(t)
	o.running = map[string]context.CancelFunc{}
	o.liveP = map[string]*store.Project{}
	p.Status = "paused"
	p.StageStates = map[string]*store.StageState{"s2": {Status: "pending"}}
	_ = st.SaveProject(p)
	o.cfg.Engine.SandboxRequired = true
	if err := o.RunStage(p.ID, "s2"); err == nil || !strings.Contains(err.Error(), "沙箱") {
		t.Fatalf("SBX-08 恢复（RunStage）应重新经沙箱自检 fail-closed: %v", err)
	}
}

// TestLocalSandboxRunnerIsolation 进程级隔离切片：argv 执行 + 任务目录隔离 + Destroy 清理。
func TestLocalSandboxRunnerIsolation(t *testing.T) {
	r := NewLocalSandboxRunner(t.TempDir())
	h, err := r.Prepare(context.Background(), "task-SBX", "P-SBX")
	if err != nil {
		t.Fatal(err)
	}
	// argv 数组执行（避免 shell 字符串拼接——方案 §6.3）
	stdout, _, code, rerr := h.Run(context.Background(), []string{"echo", "sandbox-ok"})
	if rerr != nil || code != 0 || !strings.Contains(stdout, "sandbox-ok") {
		t.Fatalf("argv 执行应成功: out=%s code=%d err=%v", stdout, code, rerr)
	}
	// 任务工作目录隔离：写落在 task dir
	_, _, _, _ = h.Run(context.Background(), []string{"touch", "probe.txt"})
	files := h.(*localSandboxHandle).dirFiles()
	hit := false
	for _, f := range files {
		if strings.Contains(f, "probe.txt") {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("任务产物应落在隔离工作目录: %v", files)
	}
	// Destroy 清理
	if err := h.Destroy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files := h.(*localSandboxHandle).dirFiles(); len(files) != 0 {
		t.Fatalf("Destroy 后任务目录应清理: %v", files)
	}
}

// TestDomainRepositoryEndpoints DomainRepository：Endpoint 规范模型读写。
func TestDomainRepositoryEndpoints(t *testing.T) {
	o, st, p := v940EngOrch(t)
	repo := NewDomainRepository(st)
	id, err := repo.UpsertEndpoint(&store.EndpointRecord{ProjectID: p.ID, AssetID: "a-1",
		Scheme: "https", Host: "t.example.com", Path: "/api/user", Method: "GET", Status: "open"})
	if err != nil {
		t.Fatal(err)
	}
	eps, _ := repo.ListEndpoints(p.ID)
	if len(eps) != 1 || eps[0].Path != "/api/user" || eps[0].ID == "" {
		t.Fatalf("Endpoint 应规范入账: %+v", eps)
	}
	_ = id
	_ = o
}

// TestAuditEventChain AuditEvent：Gateway.Authorize 决策写审计（correlation 贯通）。
func TestAuditEventChain(t *testing.T) {
	o, st, p := v940EngOrch(t)
	repo := NewDomainRepository(st)
	g := &TaskGateway{o: o, ProjectID: p.ID}
	g.Authorize("T-AUDIT", "s4", "echo audit-chain-probe")
	events, _ := repo.ListAuditEvents(p.ID)
	found := false
	for _, e := range events {
		if e.Action == "echo audit-chain-probe" && e.Decision != "" && e.CorrelationID != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Gateway 决策应写 AuditEvent（decision/correlation 贯通）: %d 条", len(events))
	}
}
