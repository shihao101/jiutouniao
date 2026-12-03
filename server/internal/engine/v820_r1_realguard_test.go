package engine

import (
	"context"
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/events"
	"jiutouniao/internal/store"
)

// v8.2.0 R1 验收（真实特征库口径）：socat 反弹 / msfvenom 生成 / dd 乱序毁盘三类样例
// 在 engine 档全部拒绝或转人工——同源匹配用 config.DefaultGuard 生产默认值（非测试迷你清单）。
func TestV820R1RealGuardEngineDeny(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f, h, _, _, _ := config.DefaultGuard()
	ap := NewApprover(st, events.NewBus(), "engine")
	ap.SetGuardPatterns(f, h)
	for _, sample := range []string{
		"socat TCP-LISTEN:4444,fork EXEC:/bin/sh", // R5 后 HighRisk → R1 同源拒绝
		"msfvenom -p linux/x64/shell_reverse_tcp LHOST=1.2.3.4",
	} {
		_, err := ap.Request(context.Background(), "P-R1R", "s5", sample, "L1") // 模拟分级漏报为 L1
		if err == nil {
			t.Fatalf("R1 验收：engine 档 %q 应拒绝", sample)
		}
	}
	// dd 乱序毁盘：R5 后为 FORBIDDEN——执行器层直接拒绝（不到审批），此处验证裁决层同样拒绝
	if _, err := ap.Request(context.Background(), "P-R1R", "s5", "dd of=/dev/sda if=/dev/zero", "L2"); err == nil {
		t.Fatal("R1 验收：dd 乱序毁盘应拒绝")
	}
}
