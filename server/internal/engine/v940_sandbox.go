package engine

// v9.4.0 P0-04 任务级工具执行隔离切片（方案 V1.0 §6.2/§6.4/§6.5 SBX-07）：
//   - SandboxRunner：任务级隔离执行环境接口（R3 第二步起点——现有 Executor 作为
//     LocalExecutor 仅供开发模式；生产配置必须选择隔离 Runner）；
//   - sandboxStartupCheck：生产模式（engine.sandbox_required=true）自检——Runner 未装配
//     fail-closed 拒绝启动（SBX-07：未满足安全配置不允许进入 RUNNING）。
//   完整容器级沙箱（SBX-01..06/08：宿主隔离/跨项目隔离/网络阻断/资源 cgroup）属 R3
//   全量工作包，本轮未完成并如实标注；compose 已落 no-new-privileges/pids/mem 非破坏硬化。

import (
	"context"
	"fmt"
	"strings"
)

// SandboxRunner 任务级隔离执行环境接口（R3 起点）。
type SandboxRunner interface {
	// Prepare 为任务创建短生命周期隔离环境（只读工具目录/任务工作目录挂载/最小凭据引用）。
	Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error)
}

// SandboxHandle 隔离环境句柄（执行与销毁）。
type SandboxHandle interface {
	Run(ctx context.Context, argv []string) (stdout, stderr string, exitCode int, err error)
	Destroy(ctx context.Context) error // 终止 cgroup/container，确认无残留进程与网络连接
}

// sandboxRunner 生产装配的隔离执行器（nil=未装配；生产模式缺省 fail-closed）。
var _ = fmt.Sprintf

func (o *Orchestrator) sandboxRunner() SandboxRunner { return o.sandbox }

// SetSandboxRunner 装配容器级隔离执行器（main.go 生产模式调用；SBX-07 自检消费）。
func (o *Orchestrator) SetSandboxRunner(r SandboxRunner) { o.sandbox = r }

// sandboxStartupCheck SBX-07：生产模式隔离自检（StartProject/RunStage 入口调用）。
func (o *Orchestrator) sandboxStartupCheck() error {
	if !o.cfg.Engine.SandboxRequired {
		return nil // 开发模式：LocalExecutor 渐进迁移口径
	}
	if o.sandbox == nil {
		return fmt.Errorf("沙箱自检失败：生产模式（engine.sandbox_required=true）要求任务级隔离执行器已装配，" +
			"当前 SandboxRunner 未配置——拒绝启动项目（SBX-07 fail-closed）；" +
			"开发/评测环境请显式设 sandbox_required=false 并承担隔离风险")
	}
	return nil
}

// PropagateKillToTaskGraphs v9.6.2（方案 V1.0 §7.4 DAG-08 V2）：项目熔断传播到全部
// 阶段任务图——非终态任务全量 CANCELLED 并持久化（重启不复活；与 Kill 的子代理/
// 异步/审批级联同链）。
func (o *Orchestrator) PropagateKillToTaskGraphs(projectID string) {
	prefix := projectID + "|"
	// v9.8.0（方案 V1.1 §7.4 V2 修复）：Kill 传播从 store 加载全部阶段图——
	// 修复前只遍历内存 map，未加载的图（重启后）不传播。
	o.tgMu.Lock()
	var stages []string
	for key := range o.taskGraphs {
		if strings.HasPrefix(key, prefix) {
			stages = append(stages, strings.TrimPrefix(key, prefix))
		}
	}
	// 补充 store 中可能存在但未加载的图
	if snaps, err := o.store.LoadAllTaskGraphSnapshots(projectID); err == nil {
		for _, snap := range snaps {
			found := false
			for _, s2 := range stages {
				if s2 == snap.Stage {
					found = true
					break
				}
			}
			if !found {
				stages = append(stages, snap.Stage)
			}
		}
	}
	o.tgMu.Unlock()
	for _, stage := range stages {
		g := o.taskGraphFor(projectID, stage)
		if g != nil {
			g.CancelAll("项目熔断")
			_ = o.persistTaskGraph(o.store, projectID, stage, g)
		}
	}
}
