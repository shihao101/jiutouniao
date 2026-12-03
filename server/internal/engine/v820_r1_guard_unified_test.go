package engine

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
)

// v8.2.0 R1（三视角审计·红队 R1）：审批硬拒清单与护栏特征库同源——engine 档 L1 自动批准
// 前必须先过 config 侧 FORBIDDEN/HighRisk 特征（单一事实源），分级漏报不得静默执行。
func TestEngineGuardPatternUnifiedDeniesMisclassifiedL1(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ap := NewApprover(st, events.NewBus(), "engine")
	// 与 config.json 同源的特征库（审计确认的分级漏报样例：socat 反弹 shell 被判 L1）
	ap.SetGuardPatterns([]string{`(?i)socat`}, []string{`(?i)msfvenom`})

	_, err = ap.Request(context.Background(), "P1", "s5", "socat TCP-LISTEN:4444,fork EXEC:/bin/sh", "L1")
	if err == nil || !strings.Contains(err.Error(), "GUARD_PATTERN") {
		t.Fatalf("同源特征库命中应拒绝并返回 GUARD_PATTERN 原因码, got err=%v", err)
	}
	aps, _ := st.ListApprovals("P1")
	if len(aps) != 1 || aps[0].Status != "rejected" {
		t.Fatalf("工单应 rejected: %+v", aps)
	}
}

// redteam 档 L2 同样先过同源特征库——完整攻击链档也不放行 FORBIDDEN 特征。
func TestEngineGuardPatternUnifiedDeniesL2Redteam(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SaveProject(&store.Project{ID: "P2", ExecutionProfile: "redteam"}); err != nil {
		t.Fatal(err)
	}
	ap := NewApprover(st, events.NewBus(), "engine")
	ap.SetGuardPatterns([]string{`(?i)mkfs`}, nil)

	_, err = ap.Request(context.Background(), "P2", "s5", "mkfs.ext4 /dev/sdb1", "L2")
	if err == nil || !strings.Contains(err.Error(), "GUARD_PATTERN") {
		t.Fatalf("redteam 档 L2 命中 FORBIDDEN 特征应拒绝, got err=%v", err)
	}
}

// 未配置特征库时行为不变（向后兼容：既有部署不接 config 也能照常裁决）。
func TestEngineGuardPatternEmptyKeepsLegacyBehavior(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ap := NewApprover(st, events.NewBus(), "engine")
	verdict, why := ap.engineAdjudicate("P3", "touch poc.txt", "L1")
	if verdict != "approved" || why != "ENGINE_L1_WRITE" {
		t.Fatalf("空特征库 L1 应照旧放行, got verdict=%s why=%s", verdict, why)
	}
}
