package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v8.2.0 E9（三视角审计·工程杂项收敛）：
// ① tailString rune 安全（中文字节劈裂不再变 U+FFFD 入上下文）；
// ② tailFile Seek 尾窗（不再整量读百 MB 日志）；
// ③ runnings per-project 集合 + KillAll 全量收杀（原仅存最后一条，先结束命令的
//
//	delete 会抹掉仍在跑命令的登记）。
func TestV820E9TailStringRuneSafe(t *testing.T) {
	s := strings.Repeat("中", 600)
	out := tailString(s, 100)
	if strings.ContainsRune(out, 0xFFFD) {
		t.Fatal("尾部截断不得劈碎多字节字符")
	}
	if !strings.Contains(out, "…(仅输出尾部)") {
		t.Fatal("截断标记保留")
	}
}

func TestV820E9TailFileSeek(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "job.log")
	head := strings.Repeat("H", 2<<20)
	tail := "JT-TAIL-MARKER-结论行"
	if err := os.WriteFile(p, []byte(head+tail), 0o640); err != nil {
		t.Fatal(err)
	}
	// Seek 尾窗输出必须与「全量读+截尾」参照一致（正确性口径；效率收益在实现侧）
	whole, _ := os.ReadFile(p)
	want := tailString(string(whole), 512)
	out := tailFile(p, 512)
	if !strings.Contains(out, "JT-TAIL-MARKER-结论行") {
		t.Fatal("尾窗必须含结尾内容")
	}
	if out != want {
		t.Fatalf("Seek 尾窗输出应与参照一致:\n got=%q\nwant=%q", out, want)
	}
}

func TestV820E9KillAllKillsAllRunning(t *testing.T) {
	e := newTestExecutor(t)
	done := make(chan error, 2)
	go func() { _, err := e.Run(context.Background(), "P-E9", "sleep 5 && echo a", 20); done <- err }()
	time.Sleep(200 * time.Millisecond) // 确保第一条已注册
	go func() { _, err := e.Run(context.Background(), "P-E9", "sleep 5 && echo b", 20); done <- err }()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	e.KillAll("P-E9")
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("KillAll 后两条命令应在 2s 内终止（原仅杀最后一条）：%v", time.Since(start))
		}
	}
}
