package tools

import (
	"strings"
	"testing"
)

// v8.2.0 E3（三视角审计·工程 C1）：同步命令输出限流——原 bytes.Buffer 无上限全量收集
// （截断在读完之后），高吞吐命令 RSS 暴涨直至 OOM。limitedWriter 累计超 cap 后丢弃
// 新写入并计数；String() 组合头部+丢弃标记+尾部（丢中段，头尾保留）。
func TestV820E3LimitedWriter(t *testing.T) {
	w := newLimitedWriter(1024)
	payload := strings.Repeat("A", 600)
	head := strings.Repeat("HEAD", 200) // 800B 头
	tail := strings.Repeat("TAIL", 200) // 800B 尾
	if _, err := w.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(payload)); err != nil { // 超过 cap：丢弃
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(tail)); err != nil {
		t.Fatal(err)
	}
	if w.totalIn != 800+600+800 {
		t.Fatalf("totalIn 计数: %d", w.totalIn)
	}
	out := w.String()
	if len(out) > 1024+200 { // cap + 标记余量
		t.Fatalf("输出应受 cap 约束，实际 %d", len(out))
	}
	if !strings.HasPrefix(out, "HEAD") || !strings.HasSuffix(out, "TAIL") {
		t.Fatal("头尾必须保留")
	}
	if !strings.Contains(out, "丢弃") {
		t.Fatal("丢弃必须有标记（模型可感知中段被裁）")
	}
}
