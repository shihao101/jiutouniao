package store

import (
	"testing"
)

// v8.5.0 方案 v2 §3.5 治理门存储投影缓存：逐命令热路径（ListAssets×2/ListEvidence/
// ListApprovals/ListTimeline）走 per-project 缓存，写侧失效；跨项目隔离不串数据。
func TestV850StoreProjectionCache(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	id1, _ := st.AddAsset(&Asset{ProjectID: "P1", Type: "域名", Value: "a.test", ScopeStatus: "in_scope", ScopeEvidence: "授权清单"})
	l1, err := st.ListAssetsCached("P1")
	if err != nil || len(l1) != 1 {
		t.Fatalf("首次取数: %v %d", err, len(l1))
	}
	l2, _ := st.ListAssetsCached("P1")
	if len(l2) != 1 || l1[0] != l2[0] {
		t.Fatalf("二次取数应命中缓存（同指针）")
	}
	// 写侧失效：新增资产后缓存重建
	if _, err := st.AddAsset(&Asset{ProjectID: "P1", Type: "域名", Value: "b.test", ScopeStatus: "in_scope", ScopeEvidence: "授权清单"}); err != nil {
		t.Fatal(err)
	}
	l3, _ := st.ListAssetsCached("P1")
	if len(l3) != 2 || l3[0] == l1[0] {
		t.Fatalf("写侧失效后应重建缓存: %d", len(l3))
	}
	// 跨项目隔离
	l4, _ := st.ListAssetsCached("P2")
	if len(l4) != 0 {
		t.Fatalf("跨项目缓存不得串数据")
	}
	// UpdateAsset 同样失效
	a := &Asset{ProjectID: "P1", Type: "域名", Value: "b.test", ScopeStatus: "shadow_pending", Source: "CT"}
	a.ID = l3[1].ID
	if err := st.UpdateAsset(a); err != nil {
		t.Fatal(err)
	}
	l5, _ := st.ListAssetsCached("P1")
	if l5[1].ScopeStatus != "shadow_pending" {
		t.Fatalf("UpdateAsset 后缓存应反映新状态")
	}
	// approvals/evidence/timeline/findings 各桶失效语义抽查
	_, _ = st.AddApproval(&Approval{ProjectID: "P1", Kind: "scope_extension", Target: "x.test", Status: "pending", Risk: "L2"})
	ap, _ := st.ListApprovalsCached("P1")
	if len(ap) != 1 {
		t.Fatalf("approvals 缓存取数: %d", len(ap))
	}
	_, _ = st.AddEvidence(&EvidenceRecord{ProjectID: "P1", Type: "command", Input: "cmd", Output: "out", ApprovedBy: "auto"})
	ev, _ := st.ListEvidenceCached("P1")
	if len(ev) != 1 {
		t.Fatalf("evidence 缓存取数: %d", len(ev))
	}
	_, _ = st.AddTimeline(&TimelineEvent{ProjectID: "P1", Event: "e1"})
	tl, _ := st.ListTimelineCached("P1")
	if len(tl) != 1 {
		t.Fatalf("timeline 缓存取数: %d", len(tl))
	}
	_, _ = st.AddFinding(&Finding{ProjectID: "P1", Title: "f1", Severity: "低", Confidence: "确证"})
	fd, _ := st.ListFindingsCached("P1")
	if len(fd) != 1 {
		t.Fatalf("findings 缓存取数: %d", len(fd))
	}
	_ = id1
}
