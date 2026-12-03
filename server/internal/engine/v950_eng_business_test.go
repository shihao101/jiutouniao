package engine

// v9.5.0 P0-01 五引擎真实业务执行回归测试（方案 V1.0 §3.3/§3.5 ENG-01..05）：
// 引擎是领域写回服务——消费 Task Payload（采集结果/矩阵规格/测试动作/确证发现引用），
// 经 Gateway 治理链执行动作、把产物写回共享事实源、返回结构化结果与引用；
// 固定摘要形态已移除（v9.4.0），本轮补齐业务写回与产物契约。

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// TestENG01E1AssetWriteback ENG-01：E1 消费采集 Payload → 实际新增/更新资产记录（task_id 关联）。
func TestENG01E1AssetWriteback(t *testing.T) {
	o, st, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s1")
	task := &EngineTask{ID: "T-E1", ProjectID: p.ID, Stage: "s1", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Assets: []AssetSpec{
			{Value: "app.example.com", Kind: "domain", Source: "dns-recon"},
			{Value: "198.51.100.7", Kind: "ip", Source: "dns-recon"},
		}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("ENG-01 写回应成功: %s (%s)", res.Status, res.ReasonCode)
	}
	assets, _ := st.ListAssets(p.ID)
	if len(assets) != 2 {
		t.Fatalf("ENG-01 资产应实际入账 2 条，实得 %d", len(assets))
	}
	found := map[string]bool{}
	for _, a := range assets {
		found[a.Value] = true
	}
	if !found["app.example.com"] || !found["198.51.100.7"] {
		t.Fatalf("ENG-01 资产值应入账: %+v", assets)
	}
	if len(res.ProducedAssets) != 2 {
		t.Fatalf("ENG-01 ProducedAssets 应返回产物引用: %+v", res.ProducedAssets)
	}
}

// TestENG02E2MatrixGeneration ENG-02：E2 消费矩阵规格 → CoverageCell 真实生成 + 下游任务。
func TestENG02E2MatrixGeneration(t *testing.T) {
	o, st, p := v940EngOrch(t)
	reg := o.engineRegistry()
	e := reg.ForStage("s3")
	task := &EngineTask{ID: "T-E2", ProjectID: p.ID, Stage: "s3", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Cells: []CellSpec{
			{Endpoint: "/api/user", VulnClass: "越权", IdentityRef: "anonymous"},
			{Endpoint: "/api/login", VulnClass: "认证", IdentityRef: "anonymous"},
		}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	cov, _ := st.ListCoverage(p.ID)
	if len(cov) != 2 {
		t.Fatalf("ENG-02 CoverageCell 应实际生成 2 个，实得 %d", len(cov))
	}
	if res.Status != "succeeded" || len(res.ChildTaskIDs) != 2 {
		t.Fatalf("ENG-02 下游任务应生成: status=%s children=%v", res.Status, res.ChildTaskIDs)
	}
	for _, ct := range res.ChildTaskIDs {
		sub, err := st.GetSubtask(ct)
		if err != nil || sub.ProjectID != p.ID {
			t.Fatalf("ENG-02 下游任务应在台账: %s", ct)
		}
	}
}

// TestENG03E3ActionObservation ENG-03：E3 经 Gateway 发起获准动作 → 观察解析 →
// Finding/Coverage/Evidence 状态按结果更新。
func TestENG03E3ActionObservation(t *testing.T) {
	o, st, p := v940EngOrch(t)
	if _, err := st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: "/api/admin",
		VulnClass: "越权", Status: "needs_follow_up"}); err != nil {
		t.Fatal(err)
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s4")
	task := &EngineTask{ID: "T-E3", ProjectID: p.ID, Stage: "s4", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{Action: &ActionSpec{
			Name: "匿名基线探测 /api/admin", Command: "echo admin-panel-reachable",
			PositiveObs: "admin-panel-reachable", CoverageEndpoint: "/api/admin", VulnClass: "越权"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("ENG-03 应成功: %s (%s)", res.Status, res.ReasonCode)
	}
	// 观察命中 → 候选发现登记（Finding 入账，置信度疑似——确证走 v9.0 四件套）
	fs, _ := st.ListFindings(p.ID)
	if len(fs) != 1 || fs[0].Confidence != "疑似" {
		t.Fatalf("ENG-03 观察命中应登记疑似候选: %+v", fs)
	}
	// 证据落库
	evs, _ := st.ListEvidence(p.ID)
	if len(evs) == 0 {
		t.Fatal("ENG-03 动作证据应落库")
	}
	// Coverage 更新
	cov, _ := st.ListCoverage(p.ID)
	updated := false
	for _, c := range cov {
		if c.Endpoint == "/api/admin" && c.Status == "needs_follow_up" && strings.Contains(c.Notes, "ENG-03") {
			updated = true
		}
	}
	if !updated {
		t.Fatalf("ENG-03 Coverage 应按观察更新留痕: %+v", cov)
	}
}

// TestENG04E4BlockedWithoutConfirmed ENG-04：E4 无已确证前置 → BLOCKED + 缺失前置清单。
func TestENG04E4BlockedWithoutConfirmed(t *testing.T) {
	o, st, p := v940EngOrch(t)
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "疑似项",
		Severity: "中", Detail: "d", Confidence: "疑似"}); err != nil {
		t.Fatal(err)
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s6")
	task := &EngineTask{ID: "T-E4", ProjectID: p.ID, Stage: "s6", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{FindingRefs: []string{"F-NOSUCH"}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "blocked" {
		t.Fatalf("ENG-04 无确证前置应 BLOCKED，实得 %s", res.Status)
	}
	if !strings.Contains(res.ReasonCode, "前置") {
		t.Fatalf("ENG-04 应列出缺失前置: %s", res.ReasonCode)
	}
}

// TestENG04E4ConsumesConfirmed ENG-04 补：确证前置在案 → 构建攻击路径节点并产出影响证据。
func TestENG04E4ConsumesConfirmed(t *testing.T) {
	o, st, p := v940EngOrch(t)
	fid, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "未授权管理面",
		Severity: "高", Detail: "确证", Confidence: "确证", Primitives: []string{"AUTHZ"},
		POC: []store.FindingPOC{{Request: "GET /", Response: "200"}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := o.engineRegistry()
	e := reg.ForStage("s6")
	task := &EngineTask{ID: "T-E4B", ProjectID: p.ID, Stage: "s6", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{FindingRefs: []string{fid}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("确证前置应放行: %s (%s)", res.Status, res.ReasonCode)
	}
	graphs, _ := st.ListAttackGraphs(p.ID)
	if len(graphs) != 1 || len(graphs[0].Nodes) == 0 {
		t.Fatalf("ENG-04 攻击路径节点应落库: %+v", graphs)
	}
}

// TestENG05E5ReportStats ENG-05：E5 报告数字由结构化查询生成；伪造引用失败。
func TestENG05E5ReportStats(t *testing.T) {
	o, st, p := v940EngOrch(t)
	if _, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "确认项",
		Severity: "高", Detail: "d", Confidence: "确证",
		POC: []store.FindingPOC{{Request: "GET /", Response: "200"}}}); err != nil {
		t.Fatal(err)
	}
	evID, _ := st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s4",
		Type: "command", Input: "curl", Output: "200 OK"})
	reg := o.engineRegistry()
	e := reg.ForStage("s8")
	task := &EngineTask{ID: "T-E5", ProjectID: p.ID, Stage: "s8", Target: p.Target,
		Gateway: &TaskGateway{o: o, ProjectID: p.ID},
		Payload: &EnginePayload{ReportEvidenceRefs: []string{evID}}}
	plan, _ := e.Plan(task)
	res, err := e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("ENG-05 应成功: %s", res.Status)
	}
	// 报告统计快照落盘且数字可追溯（findings=1 confirmed=1）
	if res.Metrics.FindingsTotal != 1 || res.Metrics.FindingsConfirmed != 1 {
		t.Fatalf("ENG-05 统计快照应来自结构化查询: %+v", res.Metrics)
	}
	// 伪造证据引用 → 失败
	task.Payload.ReportEvidenceRefs = []string{"EV-FAKE777"}
	res, err = e.Execute(task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status == "succeeded" {
		t.Fatal("ENG-05 伪造证据引用不得成功")
	}
}
