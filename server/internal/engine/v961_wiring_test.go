package engine

// v9.6.1 交叉核对回归测试（v9.6.0 三项交付的四维核查）：
//   W1 E2 下游任务入任务图——跨阶段依赖边（E2 s3 → E3 s4）持久化（§7.4 停止传播/
//      恢复覆盖引擎生成任务；修复前 E2 直插台账绕过任务图）。
//   W2 E3 动作经 SandboxRunner——生产模式（沙箱已装配）下获准命令在隔离环境执行
//      （§6.4 第四步：同步路径迁移 SandboxRunner，不留隐式本地 Bash 旁路）。
//   W3 沙箱参数暴露面——sandbox_required/image/network 进示例配置（操作者可见，
//      配套 §4.1 回滚通道口径）。

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestW1E2DownstreamInGraph W1：E2 写回后下游任务在项目级任务图（s4 图）且依赖边持久化。
func TestW1E2DownstreamInGraph(t *testing.T) {
	o, st, p := v940EngOrch(t)
	if o.taskGraphs == nil {
		o.taskGraphs = map[string]*TaskGraph{}
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s3")
	task := &EngineTask{ID: "T-W1", ProjectID: p.ID, Stage: "s3", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Cells: []CellSpec{
			{Endpoint: "/api/user", VulnClass: "越权", IdentityRef: "anonymous"}}}}
	plan, _ := e.Plan(task)
	res, _ := e.Execute(task, plan)
	if res.Status != "succeeded" || len(res.ChildTaskIDs) != 1 {
		t.Fatalf("前置：E2 应生成 1 下游任务: %s %v", res.Status, res.ChildTaskIDs)
	}
	// 下游任务在 s4 任务图中（跨阶段边持久化——快照含该节点）
	g := o.taskGraphFor(p.ID, "s4")
	if g.Status(res.ChildTaskIDs[0]) != TaskReady {
		t.Fatalf("W1 下游任务应在 s4 任务图（READY），实得 %s", g.Status(res.ChildTaskIDs[0]))
	}
	// 快照持久化：新图恢复后仍在
	g2, errTxt := o.loadTaskGraph(st, p.ID, "s4")
	if errTxt != "" {
		t.Fatal(errTxt)
	}
	if g2.Status(res.ChildTaskIDs[0]) != TaskReady {
		t.Fatal("W1 下游任务应持久化（恢复后仍在图）")
	}
}

// fakeSandboxRunner 记录执行的 argv（W2 断言命令经沙箱）。
type fakeSandboxRunner struct{ execed [][]string }

func (f *fakeSandboxRunner) Prepare(ctx context.Context, taskID, projectID string) (SandboxHandle, error) {
	return &fakeSandboxHandle{runner: f}, nil
}

type fakeSandboxHandle struct{ runner *fakeSandboxRunner }

func (h *fakeSandboxHandle) Run(ctx context.Context, argv []string) (string, string, int, error) {
	h.runner.execed = append(h.runner.execed, argv)
	return "sandbox-marker-output", "", 0, nil
}

func (h *fakeSandboxHandle) Destroy(ctx context.Context) error { return nil }

// TestW2E3UsesSandbox W2：沙箱已装配时 E3 动作经 SandboxRunner 执行（非本地 Bash）。
func TestW2E3UsesSandbox(t *testing.T) {
	o, st, p := v940EngOrch(t)
	fake := &fakeSandboxRunner{}
	o.sandbox = fake
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-W2", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "匿名探测", Command: "echo sandbox-marker-output",
			PositiveObs: "sandbox-marker-output", CoverageEndpoint: "/api/x", VulnClass: "越权"}}}
	plan, _ := e.Plan(task)
	res, _ := e.Execute(task, plan)
	if res.Status != "succeeded" {
		t.Fatalf("W2 沙箱执行应成功: %s (%s)", res.Status, res.ReasonCode)
	}
	if len(fake.execed) == 0 {
		t.Fatal("W2 E3 动作必须经 SandboxRunner 执行（生产模式不留本地 Bash 旁路）")
	}
	// 观察来自沙箱输出
	fs, _ := st.ListFindings(p.ID)
	if len(fs) != 1 || fs[0].Confidence != "疑似" {
		t.Fatalf("W2 沙箱输出观察解析应入账: %+v", fs)
	}
}

// TestW3SandboxParamsExposed W3：沙箱参数进示例配置（操作者可见）。
func TestW3SandboxParamsExposed(t *testing.T) {
	raw, err := readFileRel("../../config.example.json")
	if err != nil {
		raw, err = readFileRel("../../../config.example.json")
		if err != nil {
			t.Skip("config.example.json 不可达")
		}
	}
	for _, key := range []string{"sandbox_required", "sandbox_image", "sandbox_network"} {
		if !strings.Contains(raw, key) {
			t.Fatalf("W3 %s 未暴露进示例配置（操作者不可见）", key)
		}
	}
}

func readFileRel(rel string) (string, error) {
	b, err := os.ReadFile(rel)
	return string(b), err
}
