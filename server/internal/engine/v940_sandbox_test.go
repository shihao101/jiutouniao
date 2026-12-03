package engine

// v9.4.0 P0-04 切片回归测试（方案 V1.0 §6.4 第一步/§6.5 SBX-07）：
//   生产模式（engine.sandbox_required=true）下 SandboxRunner 未装配 → 启动 fail-closed
//   （SBX-07：生产模式隔离能力自检，未满足安全配置则拒绝进入 RUNNING）。
//   开发模式（缺省 false）不受影响（渐进迁移口径：现有 LocalExecutor 仅供开发模式）。
//   完整任务级容器沙箱（SBX-01..06/08）属 R3 全量工作包，本轮未完成并如实标注。

import (
	"context"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

func TestSBX07SandboxRequiredFailClosed(t *testing.T) {
	o, st, p := v889Orch(t)
	o.heads = v888Heads(t)
	o.running = map[string]context.CancelFunc{}
	o.liveP = map[string]*store.Project{}
	p.Status = "paused"
	_ = st.SaveProject(p)
	// 生产模式 + 无 SandboxRunner → 启动拒绝
	o.cfg.Engine.SandboxRequired = true
	err := o.StartProject(p.ID)
	if err == nil || !strings.Contains(err.Error(), "沙箱") {
		t.Fatalf("SBX-07 生产模式无 SandboxRunner 应 fail-closed: %v", err)
	}
	// 开发模式（缺省 false）→ 正常启动语义不受影响
	o.cfg.Engine.SandboxRequired = false
	if err := o.StartProject(p.ID); err != nil {
		t.Fatalf("开发模式启动不应被沙箱自检拦截: %v", err)
	}
}
