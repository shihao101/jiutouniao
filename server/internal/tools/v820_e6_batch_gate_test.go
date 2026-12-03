package tools

import (
	"strings"
	"testing"
	"time"
)

// v8.2.0 E6（三视角审计·工程 C5）：批任务并发闸——原 StartBatch 最多 100 目标同时起
// 独立进程组（run_async 通道不经每项目 concurrency 闸），打爆目标侧违背限速纪律；
// 批内并行度默认 8，到点轮询腾槽再放行后续目标。
func TestV820E6BatchConcurrencyGate(t *testing.T) {
	e := newTestExecutor(t)
	e.SetBatchConcurrency(2)
	targets := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		targets = append(targets, "t"+string(rune('a'+i)))
	}
	batch, err := e.StartBatch("P-E6", "sleep 1 && echo {{TARGET}}", targets, 15)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Targets) != 6 {
		t.Fatalf("全部目标应投递: %d", len(batch.Targets))
	}
	// 启动瞬间在跑数不得超过闸值 2（轮询采样）
	maxSeen := 0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && maxSeen < 6 {
		n := 0
		for _, tr := range batch.Targets {
			if strings.TrimSpace(tr.JobID) == "" {
				continue
			}
			if st, _, _, _, ok := e.PollAsync("P-E6", tr.JobID); ok && st == "running" {
				n++
			}
		}
		if n > maxSeen {
			maxSeen = n
		}
		time.Sleep(30 * time.Millisecond)
	}
	if maxSeen > 2 {
		t.Fatalf("批内并发应被闸在 2，峰值 %d", maxSeen)
	}
}
