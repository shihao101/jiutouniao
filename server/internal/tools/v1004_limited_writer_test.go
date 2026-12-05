package tools

// v10.0.4（BUG-009）回归：limitedWriter 必须遵守 io.Writer 契约（返回本次写入长度）。
// 原实现返回累计 totalIn → io.Copy 多块写入触发 errInvalidWrite（"invalid write result"），
// 成功命令被误标执行错误（生产 S4 实测复现）。还原方式：把 Write 的返回值改回 w.totalIn，
// 本测试即抓出。

import (
	"io"
	"strings"
	"testing"
)

func TestV1004_LimitedWriterIOWriterContract(t *testing.T) {
	// 多块写入（模拟进程管道分块输出），经 io.Copy 拷入 limitedWriter
	lw := newLimitedWriter(64 * 1024)
	src := strings.NewReader(strings.Repeat("A", 8192) + strings.Repeat("B", 8192))
	n, err := io.Copy(lw, src)
	if err != nil {
		t.Fatalf("io.Copy 报错（BUG-009 回归失败，原返回累计值即此症状）: %v", err)
	}
	if n != int64(16384) {
		t.Fatalf("io.Copy 拷贝字节数不符: %d", n)
	}
	if lw.totalIn != 16384 {
		t.Fatalf("totalIn 统计不符: %d", lw.totalIn)
	}
	// 全量未超限时 String 应还原全部内容
	s := lw.String()
	if len(s) != 16384 || strings.Count(s, "A") != 8192 {
		t.Fatalf("未超限输出还原不完整: len=%d", len(s))
	}
	// 超限路径：头尾保留 + 中段丢弃标记
	lw2 := newLimitedWriter(1024)
	src2 := strings.NewReader(strings.Repeat("X", 8192))
	if _, err := io.Copy(lw2, src2); err != nil {
		t.Fatalf("超限路径 io.Copy 报错: %v", err)
	}
	s2 := lw2.String()
	if !strings.Contains(s2, "输出限流") {
		t.Fatalf("超限输出缺限流标记")
	}
	if len(s2) > 2048 {
		t.Fatalf("超限输出未收敛: len=%d", len(s2))
	}
}
