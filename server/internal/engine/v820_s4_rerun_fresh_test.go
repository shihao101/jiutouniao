package engine

import (
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// v8.2.0 S4（三视角审计·实战 B-2/H-1）：重跑场景产出校验起点——StartedAt 首启保护
// 使重跑/续跑时上一轮全部文件都算 fresh，「必须新增文件」防幻觉校验虚设；
// RunStartedAt 每次进入覆盖，fresh 校验改用本次运行起点（旧库无字段回退 StartedAt）。
func TestV820S4RunStartedAt(t *testing.T) {
	st := &store.StageState{Status: "done", StartedAt: "2026-11-29T08:00:00Z"}
	beginStageRun(st)
	if st.RunStartedAt == "" {
		t.Fatal("beginStageRun 必须覆盖 RunStartedAt")
	}
	if st.StartedAt != "2026-11-29T08:00:00Z" {
		t.Fatal("StartedAt 首启保护语义不变")
	}
	// fresh 校验起点 = 本次运行起点（重跑前写的旧文件不再算新增）
	runStart, _ := time.Parse(time.RFC3339, st.RunStartedAt)
	cutoff := stageFreshCutoff(st)
	if !cutoff.Equal(runStart) {
		t.Fatalf("cutoff 应为 RunStartedAt: got %v want %v", cutoff, runStart)
	}
	// 旧库回退：RunStartedAt 为空时回退 StartedAt（持久化兼容）
	legacy := &store.StageState{StartedAt: "2026-11-29T08:00:00Z"}
	if !stageFreshCutoff(legacy).Equal(time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("旧库应回退 StartedAt: %v", stageFreshCutoff(legacy))
	}
}
