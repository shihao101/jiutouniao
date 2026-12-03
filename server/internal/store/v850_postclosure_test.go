package store

import (
	"strings"
	"testing"
)

// v8.5.0 方案 v2 §2.1 报告-账本回写机制：S8 收口后新增/修订的发现与覆盖单元自动打
// post_closure 标记并留痕——报告版本化与增补回填的结构化事实源（实测 F-C5473D6B72 类
// 补测发现不进 findings.json、影响升级不回报告的账本滞后问题）。
func TestV850PostClosureTagging(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 已收口项目：s8 阶段 done
	p := &Project{ID: "P-PC", Name: "已收口", Status: "finished",
		StageStates: map[string]*StageState{"s8": {Status: "done"}}}
	if err := st.CreateProject(p); err != nil {
		t.Fatal(err)
	}
	id, err := st.AddFinding(&Finding{ProjectID: p.ID, Stage: "s4", Title: "补测新发现", Severity: "低", Confidence: "确证"})
	if err != nil {
		t.Fatal(err)
	}
	var tagged *Finding
	fs, _ := st.ListFindings(p.ID)
	for _, f := range fs {
		if f.ID == id {
			tagged = f
		}
	}
	if tagged == nil || !tagged.PostClosure {
		t.Fatalf("S8 收口后新增发现应自动打 post_closure 标记: %+v", tagged)
	}
	tls, _ := st.ListTimeline(p.ID)
	noted := false
	for _, e := range tls {
		if strings.Contains(e.Event, "报告须增补") && strings.Contains(e.Event, id) {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("post_closure 标记应留痕报告须增补事件")
	}
	// 收口后修订：UpdateFinding 同样保留/置位标记（影响升级传播）
	tagged.Detail = tagged.Detail + "；增量影响：口令明文可恢复+消费点定位"
	if err := st.UpdateFinding(tagged); err != nil {
		t.Fatal(err)
	}
	fs2, _ := st.ListFindings(p.ID)
	for _, f := range fs2 {
		if f.ID == id && !f.PostClosure {
			t.Fatalf("收口后修订不得清除 post_closure 标记")
		}
	}
	// 覆盖单元同口径
	if _, err := st.UpsertCoverage(&CoverageEntry{ProjectID: p.ID, Endpoint: "GET /x", VulnClass: "信息泄露", Status: "vulnerable"}); err != nil {
		t.Fatal(err)
	}
	cov, _ := st.ListCoverage(p.ID)
	covTagged := false
	for _, c := range cov {
		if c.PostClosure {
			covTagged = true
		}
	}
	if !covTagged {
		t.Fatalf("S8 收口后新增覆盖单元应自动打 post_closure 标记")
	}
	// 未收口项目不标记
	p2 := &Project{ID: "P-PC2", Name: "进行中", Status: "running"}
	if err := st.CreateProject(p2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFinding(&Finding{ProjectID: p2.ID, Stage: "s4", Title: "进行中发现", Severity: "低", Confidence: "确证"}); err != nil {
		t.Fatal(err)
	}
	fs3, _ := st.ListFindings(p2.ID)
	for _, f := range fs3 {
		if f.PostClosure {
			t.Fatalf("未收口项目不得打 post_closure 标记")
		}
	}
}
