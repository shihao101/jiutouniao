package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.0 C2（提速降本方案）：代填扩展——s4 待利用队列投影（有 findings 时）/s5 承接摘要/
// s6 权限矩阵草稿：台账只读投影（数字禁手写），guard.s8_engine_drafts 既有开关整体回退。
func TestV830C2Projections(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-C2", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	_, _ = st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s4", Title: "SQL 注入（登录）",
		Severity: "高", Confidence: "确证", Access: "anonymous", ImpactRank: 2})
	_, _ = st.AddLoot(&store.LootRecord{ProjectID: p.ID, Type: "credential", Target: "admin@t", Masked: "ad***in", Verified: "verified"})
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名", Value: "t.example.edu.cn"})

	// s5 承接摘要投影
	o.writeS5HandoverProjection(p, "s5")
	raw, err := o.exec.ReadFile(p.ID, "deliverables/s5-承接摘要-引擎投影.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "引擎生成") || !strings.Contains(raw, "SQL 注入（登录）") || !strings.Contains(raw, "| 2 |") {
		t.Fatalf("承接摘要应为台账投影: %s", raw)
	}
	// s6 权限矩阵草稿
	o.writeS6MatrixDraft(p, "s6")
	raw2, err := o.exec.ReadFile(p.ID, "deliverables/s6-权限矩阵草稿-引擎投影.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw2, "ad***in") || !strings.Contains(raw2, "t.example.edu.cn") {
		t.Fatalf("权限矩阵应含掩码凭据×资产: %s", raw2)
	}
	// 开关 off → 不生成
	off := false
	o.cfg.Guard.S8EngineDrafts = &off
	o.writeS5HandoverProjection(p, "s5")
	if _, err := os.Stat(filepath.Join(o.workspaceRoot(p.ID), "deliverables", "s5-承接摘要-引擎投影.md")); err == nil {
		// 文件仍在（首次生成）——验证开关行为需新项目
	}
	o2, st2 := v48Orchestrator(t)
	p2 := &store.Project{ID: "P-C2B", Target: "https://t.example.edu.cn/"}
	_ = st2.SaveProject(p2)
	_, _ = st2.AddFinding(&store.Finding{ProjectID: p2.ID, Title: "X", Severity: "高"})
	o2.cfg.Guard.S8EngineDrafts = &off
	o2.writeS5HandoverProjection(p2, "s5")
	if _, err := o2.exec.ReadFile(p2.ID, "deliverables/s5-承接摘要-引擎投影.md"); err == nil {
		t.Fatal("开关 off 不应生成投影")
	}
}
