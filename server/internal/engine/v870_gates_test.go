package engine

import (
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

func v870Project(t *testing.T, o *Orchestrator, id string) *store.Project {
	t.Helper()
	p := &store.Project{ID: id, Name: "v870 门", Authorized: true,
		Target: "https://a.example.com", ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	_ = o.store.SaveProject(p)
	return p
}

// TestV870ChannelSnapshotGate v8.7.0 G1.2（K1）：s2/s4/s5 存在 channel_blocked 覆盖条目时，
// 判定通道失效前必须留 channel-snapshot 快照或显式豁免。
func TestV870ChannelSnapshotGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v870Project(t, o, "P-V870-CHAN")
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/api", VulnClass: "注入探针", Status: "needs_follow_up",
		ObservedResult: "channel_blocked", Notes: "批量全 000"})

	// ① 无快照无豁免 → 拦截并给出快照命令
	issues := o.channelSnapshotIssues(p, "s4")
	if len(issues) != 1 || !strings.Contains(issues[0], "channel-snapshot") {
		t.Fatalf("channel_blocked 无快照应拦截: %v", issues)
	}
	if !strings.Contains(issues[0], "通道豁免") {
		t.Fatalf("拦截文案应给出豁免写法: %v", issues[0])
	}
	// ② 留快照后放行
	_, _ = o.exec.WriteFile(p.ID, "evidence/channel-snapshot-20261203.json", "{}")
	if issues := o.channelSnapshotIssues(p, "s4"); len(issues) != 0 {
		t.Fatalf("有快照应放行: %v", issues)
	}
	// ③ 无快照但交付物声明豁免 → 放行
	o2, _ := v48Orchestrator(t)
	p2 := v870Project(t, o2, "P-V870-CHAN2")
	_, _ = o2.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p2.ID, Stage: "s4",
		Endpoint: "https://a.example.com/api", VulnClass: "注入探针", Status: "needs_follow_up",
		ObservedResult: "channel_blocked"})
	_, _ = o2.exec.WriteFile(p2.ID, "deliverables/s4-受限项.md", "通道豁免：无浏览器通道，走 HTTP 协议变体复测")
	if issues := o2.channelSnapshotIssues(p2, "s4"); len(issues) != 0 {
		t.Fatalf("豁免声明应放行: %v", issues)
	}
	// ④ 非 channel_blocked 条目不触发
	o3, _ := v48Orchestrator(t)
	p3 := v870Project(t, o3, "P-V870-CHAN3")
	_, _ = o3.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p3.ID, Stage: "s4",
		Endpoint: "https://a.example.com/api", VulnClass: "注入探针", Status: "ruled_out",
		ObservedResult: "negative_valid"})
	if issues := o3.channelSnapshotIssues(p3, "s4"); len(issues) != 0 {
		t.Fatalf("无 channel_blocked 不应拦截: %v", issues)
	}
	// ⑤ s1/s7 阶段不启用
	if issues := o.channelSnapshotIssues(p, "s1"); len(issues) != 0 {
		t.Fatalf("s1 不应启用通道快照门: %v", issues)
	}
	// ⑥ 开关关闭回退
	o4, _ := v48Orchestrator(t)
	f := false
	o4.cfg.Guard.ChannelSnapshotGate = &f
	p4 := v870Project(t, o4, "P-V870-CHAN4")
	_, _ = o4.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p4.ID, Stage: "s4",
		Endpoint: "https://a.example.com/api", VulnClass: "注入探针", Status: "needs_follow_up",
		ObservedResult: "channel_blocked"})
	if issues := o4.channelSnapshotIssues(p4, "s4"); len(issues) != 0 {
		t.Fatalf("开关关闭应放行: %v", issues)
	}
	_ = config.FlagOrDefault // 保持 import
}

// TestV870BehaviorClassGate v8.7.0 G1.3（K2）：s1 收口须含 behavior_class 判定行。
func TestV870BehaviorClassGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v870Project(t, o, "P-V870-BEH")
	// ① 无判定行 → 拦截
	if issues := o.behaviorClassIssues(p); len(issues) != 1 || !strings.Contains(issues[0], "behavior_class") {
		t.Fatalf("缺判定行应拦截: %v", issues)
	}
	// ② 六类之一 → 放行
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s1-资产台账.md", "| 目标 | behavior_class: js-challenge-waf | 依据：首触返回挑战页 |")
	if issues := o.behaviorClassIssues(p); len(issues) != 0 {
		t.Fatalf("有判定行应放行: %v", issues)
	}
	// ③ not_applicable 豁免 → 放行
	o2, _ := v48Orchestrator(t)
	p2 := v870Project(t, o2, "P-V870-BEH2")
	_, _ = o2.exec.WriteFile(p2.ID, "deliverables/s1-资产台账.md", "behavior_class: not_applicable 纯 API 目标无浏览器面")
	if issues := o2.behaviorClassIssues(p2); len(issues) != 0 {
		t.Fatalf("not_applicable 应豁免: %v", issues)
	}
	// ④ 开关关闭 → 放行
	o3, _ := v48Orchestrator(t)
	f := false
	o3.cfg.Guard.BehaviorClassGate = &f
	p3 := v870Project(t, o3, "P-V870-BEH3")
	if issues := o3.behaviorClassIssues(p3); len(issues) != 0 {
		t.Fatalf("开关关闭应放行: %v", issues)
	}
}

// TestV870HandoverQuadGate v8.7.0 G1.4：s7 移交清单四要素。
func TestV870HandoverQuadGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v870Project(t, o, "P-V870-QUAD")
	// ① 缺「验证命令」要素 → 拦截
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-需人工清理清单.md",
		"# 需人工清理清单\n| 位置 | 指纹 | 建议清理命令 |\n| webshell.php | md5abc | rm 该文件由人工执行 |")
	if issues := o.handoverQuadIssues(p); len(issues) != 1 || !strings.Contains(issues[0], "验证命令") {
		t.Fatalf("缺四要素应拦截: %v", issues)
	}
	// ② 四要素齐 → 放行
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-需人工清理清单.md",
		"# 需人工清理清单\n| 位置 | 指纹 | 建议清理命令 | 验证命令 |\n| webshell.php | md5abc | 人工删除 | ls 确认不存在 |")
	if issues := o.handoverQuadIssues(p); len(issues) != 0 {
		t.Fatalf("四要素齐应放行: %v", issues)
	}
	// ③ 显式空集 → 放行
	o2, _ := v48Orchestrator(t)
	p2 := v870Project(t, o2, "P-V870-QUAD2")
	_, _ = o2.exec.WriteFile(p2.ID, "deliverables/s7-待续清单处置.md", "# 待续清单\n待续清单为空集，无移交项")
	if issues := o2.handoverQuadIssues(p2); len(issues) != 0 {
		t.Fatalf("空集应放行: %v", issues)
	}
	// ④ 无清单文件 → 放行（无移交语义）
	o3, _ := v48Orchestrator(t)
	p3 := v870Project(t, o3, "P-V870-QUAD3")
	if issues := o3.handoverQuadIssues(p3); len(issues) != 0 {
		t.Fatalf("无清单文件应放行: %v", issues)
	}
	// ⑤ 开关关闭 → 放行
	o4, _ := v48Orchestrator(t)
	f := false
	o4.cfg.Guard.HandoverQuadGate = &f
	p4 := v870Project(t, o4, "P-V870-QUAD4")
	_, _ = o4.exec.WriteFile(p4.ID, "deliverables/s7-需人工清理清单.md", "只有位置")
	if issues := o4.handoverQuadIssues(p4); len(issues) != 0 {
		t.Fatalf("开关关闭应放行: %v", issues)
	}
}

// TestV870FanoutHint v8.7.0 G1.6：s4 固定节点（第 8/16/24 轮）零扇出且覆盖单元 ≥12 → 注入软提示。
func TestV870FanoutHint(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v870Project(t, o, "P-V870-FAN")
	for i := 0; i < 12; i++ {
		_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
			Endpoint: fmt.Sprintf("https://a.example.com/p%d", i), VulnClass: "注入探针", Status: "needs_follow_up"})
	}
	// ① 第 8 轮（iter=7）零扇出 → 提示
	if msg := o.fanoutHintMessage(p, "s4", 7, 0); msg == "" || !strings.Contains(msg, "spawn_subagent") {
		t.Fatalf("第 8 轮零扇出应提示: %q", msg)
	}
	// ② iter 非固定节点 → 空
	if msg := o.fanoutHintMessage(p, "s4", 8, 0); msg != "" {
		t.Fatalf("非固定节点不应提示: %q", msg)
	}
	// ③ 已扇出 → 空
	if msg := o.fanoutHintMessage(p, "s4", 15, 2); msg != "" {
		t.Fatalf("已扇出不应提示: %q", msg)
	}
	// ④ 覆盖单元不足 → 空
	o2, _ := v48Orchestrator(t)
	p2 := v870Project(t, o2, "P-V870-FAN2")
	if msg := o2.fanoutHintMessage(p2, "s4", 7, 0); msg != "" {
		t.Fatalf("覆盖单元不足不应提示: %q", msg)
	}
	// ⑤ 非 s4 阶段 → 空
	if msg := o.fanoutHintMessage(p, "s2", 7, 0); msg != "" {
		t.Fatalf("s2 不应提示: %q", msg)
	}
	// ⑥ 开关关闭 → 空
	o3, _ := v48Orchestrator(t)
	f := false
	o3.cfg.Guard.FanoutHint = &f
	p3 := v870Project(t, o3, "P-V870-FAN3")
	for i := 0; i < 12; i++ {
		_, _ = o3.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p3.ID, Stage: "s4",
			Endpoint: fmt.Sprintf("https://a.example.com/q%d", i), VulnClass: "注入探针", Status: "needs_follow_up"})
	}
	if msg := o3.fanoutHintMessage(p3, "s4", 7, 0); msg != "" {
		t.Fatalf("开关关闭不应提示: %q", msg)
	}
}

// TestV870HandoverQuadNA v8.7.0 G3：逐条「不适用+理由」豁免——全条目不适用应放行，
// 混合清单中缺要素且无不适用声明的条目仍拦截。
func TestV870HandoverQuadNA(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v870Project(t, o, "P-V870-QUAD-NA")
	// ① 全条目不适用 → 放行
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-需人工清理清单.md",
		"# 需人工清理清单\n- 目标侧零工件：不适用（无上传/无写入/无账号新增，理由=production_safe 只读档）\n")
	if issues := o.handoverQuadIssues(p); len(issues) != 0 {
		t.Fatalf("全条目不适用应放行: %v", issues)
	}
	// ② 混合：一条齐四要素、一条不适用 → 放行
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-需人工清理清单.md",
		"# 清单\n| 位置 | 指纹 | 建议清理命令 | 验证命令 |\n| a.php | h1 | 删除 | 404 |\n- 存量日志行：不适用（存量数据绝对不动，理由=清理铁律）\n")
	if issues := o.handoverQuadIssues(p); len(issues) != 0 {
		t.Fatalf("混合清单（齐+不适用）应放行: %v", issues)
	}
	// ③ 混合：一条齐四要素、一条什么都没有 → 拦截
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-需人工清理清单.md",
		"# 清单\n| 位置 | 指纹 | 建议清理命令 | 验证命令 |\n| a.php | h1 | 删除 | 404 |\n- b.php 待定\n")
	if issues := o.handoverQuadIssues(p); len(issues) != 1 {
		t.Fatalf("悬空条目应拦截: %v", issues)
	}
}
