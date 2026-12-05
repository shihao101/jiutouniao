package engine

// v10.0.2 用户实报（项目 ID 已脱敏）：熔断后操作已停但状态回写 running → 无法删除。
//   K1 旧快照回写防护：saveLiveP 不得让 Kill 前取的快照把 killed 覆盖回 running
//      （生产实证：status=running 且 kill_reason 空——KillReason 一并被旧副本抹除）。
//   K2 Kill 必须清理 running 登记表——否则 IsRunning 恒真，删除被永久拒绝。

import (
	"context"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func TestK1_StaleSnapshotCannotReviveRunning(t *testing.T) {
	o, st, p := v1002PermitOrch(t)
	// Kill 语义：状态置 killed 并落盘
	p.Status = "killed"
	p.KillReason = "用户熔断"
	p.FinishedAt = time.Now().Format(time.RFC3339)
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	// Kill 前取的旧快照（running、无 KillReason）随后回写——生产实报场景
	stale := &store.Project{ID: p.ID, Status: "running"}
	if err := o.saveLiveP(stale); err != nil {
		t.Fatal(err)
	}
	fresh, gerr := st.GetProject(p.ID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if fresh.Status != "killed" {
		t.Fatalf("K1 旧快照不得把 killed 覆盖回 running（生产实报根因），实得 %s", fresh.Status)
	}
	if fresh.KillReason != "用户熔断" {
		t.Fatalf("K1 KillReason 必须保留（不得被旧副本抹除），实得 %q", fresh.KillReason)
	}
}

func TestK2_KillClearsRunningEntry(t *testing.T) {
	o, st, p := v1002PermitOrch(t)
	o.approver = NewApprover(st, o.bus, "all")
	// 模拟运行中登记（Kill 前的 IsRunning=true 形态）
	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	if o.running == nil {
		o.running = map[string]context.CancelFunc{}
	}
	o.running[p.ID] = cancel
	if o.runCtxs == nil {
		o.runCtxs = map[string]context.Context{}
	}
	o.runCtxs[p.ID] = ctx
	o.mu.Unlock()
	p.Status = "running"
	_ = o.store.SaveProject(p)
	if !o.IsRunning(p.ID) {
		t.Fatal("预置运行登记应成立")
	}
	if err := o.Kill(p.ID, "K2 测试"); err != nil {
		t.Fatal(err)
	}
	if o.IsRunning(p.ID) {
		t.Fatal("K2 Kill 后必须清理 running 登记表（否则删除被永久拒绝）")
	}
	if err := o.DeleteProject(p.ID); err != nil {
		t.Fatalf("K2 熔断后删除必须放行: %v", err)
	}
	fresh, gerr := st.GetProject(p.ID)
	if gerr == nil {
		t.Fatalf("K2 删除后记录应移除，实得 status=%s", fresh.Status)
	}
}
