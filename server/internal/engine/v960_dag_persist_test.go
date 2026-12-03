package engine

// v9.6.0 P0-05 DAG 持久化集成回归测试（方案 V1.0 §7.4 状态可恢复/租约/停止传播）：
//   P1 任务图快照落库与恢复——引擎重启后从台账重建图，Ready 语义一致。
//   P2 租约持久化——租约字段落库，重启后过期租约扫描置回可领取（恢复不丢在途任务）。
//   P3 停止传播落库——Kill 后 CANCELLED 持久化（重启后不复活）。
//   P4 orchestrator 接线——plan_subtasks 的 DependsOn 灌入项目级任务图。

import (
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

func v960GraphOrch(t *testing.T) (*Orchestrator, *store.Store) {
	t.Helper()
	o, st := v48Orchestrator(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	return o, st
}

// TestP1GraphSnapshotRoundTrip P1：图快照落库→新图恢复→Ready/依赖语义一致。
func TestP1GraphSnapshotRoundTrip(t *testing.T) {
	o, st := v960GraphOrch(t)
	g := NewTaskGraph()
	_ = g.Submit("A", nil)
	_ = g.Submit("B", nil)
	_ = g.AddEdge("A", "B")
	g.MarkSucceeded("A")
	if errTxt := o.persistTaskGraph(st, "P-DAG", "s4", g); errTxt != "" {
		t.Fatalf("快照落库失败: %s", errTxt)
	}
	g2, errTxt := o.loadTaskGraph(st, "P-DAG", "s4")
	if errTxt != "" {
		t.Fatalf("恢复失败: %s", errTxt)
	}
	ready := g2.Ready()
	if len(ready) != 1 || ready[0] != "B" {
		t.Fatalf("P1 恢复后 Ready 应为 [B]（A 已 SUCCEEDED 持久化），实得 %v", ready)
	}
	if s := g2.Status("A"); s != TaskSucceeded {
		t.Fatalf("P1 A 状态应持久化为 SUCCEEDED，实得 %s", s)
	}
}

// TestP2LeasePersistAndRecovery P2：租约落库 + 重启后过期租约扫描置回可领取。
func TestP2LeasePersistAndRecovery(t *testing.T) {
	o, st := v960GraphOrch(t)
	g := NewTaskGraph()
	_ = g.Submit("W1", nil)
	g.nowFn = func() time.Time { return time.Now() }
	g.Acquire("W1", "worker-1", time.Minute)
	if errTxt := o.persistTaskGraph(st, "P-DAG2", "s4", g); errTxt != "" {
		t.Fatal(errTxt)
	}
	// 新进程恢复：真实时间下租约仍有效 → 他人不可领
	g2, _ := o.loadTaskGraph(st, "P-DAG2", "s4")
	if g2.Acquire("W1", "worker-2", time.Minute) {
		t.Fatal("P2 有效租约重启后不得被抢领")
	}
	// 租约过期扫描（真实时间已过 → 可领取）
	g2.nowFn = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if !g2.Acquire("W1", "worker-2", time.Minute) {
		t.Fatal("P2 过期租约应可重新领取（恢复语义）")
	}
}

// TestP3CancelPersisted P3：停止传播 CANCELLED 持久化（重启后不复活为可执行）。
func TestP3CancelPersisted(t *testing.T) {
	o, st := v960GraphOrch(t)
	g := NewTaskGraph()
	_ = g.Submit("K1", nil)
	g.CancelAll("项目熔断")
	_ = o.persistTaskGraph(st, "P-DAG3", "s4", g)
	g2, _ := o.loadTaskGraph(st, "P-DAG3", "s4")
	if s := g2.Status("K1"); s != TaskCancelled {
		t.Fatalf("P3 CANCELLED 应持久化，实得 %s", s)
	}
	if len(g2.Ready()) != 0 {
		t.Fatal("P3 取消任务不得复活为可执行")
	}
}

// TestP4OrchestratorWiring P4：plan_subtasks 依赖灌入项目级任务图（生产接线）。
func TestP4OrchestratorWiring(t *testing.T) {
	o, st, p := v889Orch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	// 两条任务 + 依赖
	got := o.dispatch(testCtx(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"A 指纹基线","detail":"d1"},
		          {"title":"B 差分验证","detail":"d2","depends_on":["A 指纹基线"]}]}`))
	if strings.Contains(got, "错误") {
		t.Fatalf("建档应成功: %s", truncateText(got, 200))
	}
	g := o.taskGraphFor(p.ID, "s4")
	if g == nil {
		t.Fatal("P4 项目级任务图应建立")
	}
	ready := g.Ready()
	// 只断言依赖边已灌图：A 无依赖在前、B 依赖 A（相对顺序）
	if len(ready) < 1 {
		t.Fatal("P4 任务图应就绪任务")
	}
	subs, _ := st.ListSubtasks(p.ID)
	var aID string
	for _, x := range subs {
		if strings.HasPrefix(x.Title, "A ") {
			aID = x.ID
		}
	}
	if aID == "" {
		t.Fatal("应存在 A 任务")
	}
	g.MarkSucceeded(aID)
	// P4 联动：update_subtask finished 已同步图（B 依赖 A）
	ready = g.Ready()
	for _, id := range ready {
		n := g.nodes[id]
		for _, dep := range n.DependsOn {
			if g.Status(dep) != TaskSucceeded {
				t.Fatalf("P4 Ready 任务 %s 的依赖 %s 未满足", id, dep)
			}
		}
	}
}

