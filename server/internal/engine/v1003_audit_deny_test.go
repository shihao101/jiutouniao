package engine

// v10.0.3（BUG-003）回归：dispatch/toolRun 通道治理拒绝必须落 audit_events（DENY）——
// 修复前仅 E1-E5 网关路径写审计，chat/run_command 通道的 PEP-07/治理门/Kill 拒绝
// 只落 Evidence+Stream，审计页面对被拦动作不可见。还原方式：删除各 auditDeny 接线
// 或 governanceGates 包装层，本测试即抓出。

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

func testOrchestratorForAuditDeny(t *testing.T) *Orchestrator {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := tools.NewExecutor(filepath.Join(dir, "ws"), 10, 64*1024, func() struct {
		Forbidden, HighRisk, MedRisk, ReadOnly, Sensitive []string
	} { f, h, m, r, se := config.DefaultGuard(); return struct {
		Forbidden, HighRisk, MedRisk, ReadOnly, Sensitive []string
	}{f, h, m, r, se} }())
	if err != nil {
		t.Fatal(err)
	}
	return &Orchestrator{
		store: st, exec: exec, bus: events.NewBus(),
		cfg:    &config.Config{DataDir: dir},
		heads:      map[string]*Head{},
		running:    map[string]context.CancelFunc{}, tokens: map[string]int64{},
		inputs:     map[string][]string{}, loops: map[string][]string{},
		liveP:      map[string]*store.Project{}, projModel: map[string]string{},
		batchStats: map[string]*batchBudgetState{}, modelWarn: map[string]bool{},
	}
}

func auditDenyReasons(t *testing.T, o *Orchestrator, projectID string) []string {
	t.Helper()
	evs, err := o.store.ListAuditEvents(projectID)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		if e.Decision == "DENY" {
			out = append(out, e.ReasonCode)
		}
	}
	return out
}

func hasReason(reasons []string, kw string) bool {
	for _, r := range reasons {
		if strings.Contains(r, kw) {
			return true
		}
	}
	return false
}

// TestV1003_AuditDenyAuthorizationGate 未授权项目的 run_command 拒绝必须落审计。
func TestV1003_AuditDenyAuthorizationGate(t *testing.T) {
	o := testOrchestratorForAuditDeny(t)
	p, err := o.CreateProject(&store.Project{Name: "BUG003-A", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	p.Authorized = false // 模拟授权被撤后仍带旧授权上下文调用（dispatch 直读内存字段）
	res := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "run_command",
		Arguments: `{"command":"curl http://127.0.0.1:1/","reason":"t"}`})
	if !strings.Contains(res, "执行被拦截") {
		t.Fatalf("授权门未拦截: %s", res)
	}
	reasons := auditDenyReasons(t, o, p.ID)
	if !hasReason(reasons, "授权未确认") {
		t.Fatalf("授权门拒绝未落 audit_events（BUG-003 回归失败）: %v", reasons)
	}
}

// TestV1003_AuditDenyUnknownTool PEP-07 未知工具拒绝必须落审计。
func TestV1003_AuditDenyUnknownTool(t *testing.T) {
	o := testOrchestratorForAuditDeny(t)
	p, err := o.CreateProject(&store.Project{ROEAcknowledgedAt: "2026-01-01T00:00:00Z",
		Name: "BUG003-B", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	res := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "totally_not_a_tool", Arguments: "{}"})
	if !strings.Contains(res, "未知工具") {
		t.Fatalf("PEP-07 未拒绝未知工具: %s", res)
	}
	reasons := auditDenyReasons(t, o, p.ID)
	if !hasReason(reasons, "unknown-tool-gate") {
		t.Fatalf("PEP-07 拒绝未落 audit_events（BUG-003 回归失败）: %v", reasons)
	}
}

// TestV1003_AuditDenyKillSwitch 熔断后的分发级拒绝必须落审计。
func TestV1003_AuditDenyKillSwitch(t *testing.T) {
	o := testOrchestratorForAuditDeny(t)
	p, err := o.CreateProject(&store.Project{ROEAcknowledgedAt: "2026-01-01T00:00:00Z",
		Name: "BUG003-C", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	p.Status = "killed"
	p.KillReason = "test-kill"
	res := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "run_command",
		Arguments: `{"command":"ls","reason":"t"}`})
	if !strings.Contains(res, "已熔断") {
		t.Fatalf("Kill Switch 未拦截: %s", res)
	}
	reasons := auditDenyReasons(t, o, p.ID)
	if !hasReason(reasons, "kill-switch-gate") {
		t.Fatalf("Kill 拒绝未落 audit_events（BUG-003 回归失败）: %v", reasons)
	}
}

// TestV1003_AuditDenyForbiddenGate 破坏性禁令拒绝必须落审计。
func TestV1003_AuditDenyForbiddenGate(t *testing.T) {
	o := testOrchestratorForAuditDeny(t)
	p, err := o.CreateProject(&store.Project{ROEAcknowledgedAt: "2026-01-01T00:00:00Z",
		Name: "BUG003-D", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	// mkfs 命中 FORBIDDEN 特征（config.go 风险特征库）；governanceGates 对本地命令放行后由 Forbidden 拒绝
	res := o.toolRunCommand(context.Background(), p, "s2", "mkfs.ext4 /dev/sda1", "回归测试")
	if !strings.Contains(res, "破坏性操作禁令") {
		t.Fatalf("Forbidden 门未拒绝: %s", res)
	}
	reasons := auditDenyReasons(t, o, p.ID)
	if !hasReason(reasons, "forbidden-gate") {
		t.Fatalf("Forbidden 拒绝未落 audit_events（BUG-003 回归失败）: %v", reasons)
	}
}

// TestV1003_AuditDenyEvidenceTrailStillWorks 双向留痕不回归：DENY 同时保留 Evidence 链。
func TestV1003_AuditDenyEvidenceTrailStillWorks(t *testing.T) {
	o := testOrchestratorForAuditDeny(t)
	p, err := o.CreateProject(&store.Project{ROEAcknowledgedAt: "2026-01-01T00:00:00Z",
		Name: "BUG003-E", Target: "http://127.0.0.1:1", Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "totally_not_a_tool", Arguments: "{}"})
	evs, err := o.store.ListEvidence(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range evs {
		if strings.Contains(e.Output, "unknown-tool-gate") {
			found = true
		}
	}
	if !found {
		t.Fatal("PEP-07 拒绝的 Evidence 留痕丢失（双向留痕回归）")
	}
}
