package engine

import (
	"strings"
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// v8.2.0 S9（三视角审计·实战 A-2）：strict 预算模式保留关键块——候选账本 open 项
// 是三态归位门的输入（每轮在场），教训块保底最近 2 条（跨项目完全省略=同类踩坑重演）；
// 时间线与 L2 工单维持省略（可经页签/search_memory 查回）。
func TestV820S9StrictKeepsKeyBlocks(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-S9", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	_, _ = st.AddCandidate(&store.Candidate{ProjectID: p.ID, Stage: "s4", Title: "未评估线索X", Disposition: "open", CreatedAt: time.Now()})
	_, _ = st.AddLesson(&store.LessonRecord{Text: "教训A：方法论提醒", CreatedAt: time.Now().Add(-2 * time.Hour)})
	_, _ = st.AddLesson(&store.LessonRecord{Text: "教训B：工具提醒", CreatedAt: time.Now().Add(-time.Hour)})
	_, _ = st.AddLesson(&store.LessonRecord{Text: "教训C：最新教训", CreatedAt: time.Now()})
	_, _ = st.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "s4", Event: "事件1", CreatedAt: time.Now()})

	pack := o.buildContextPackMode(p, "s4", true) // strict 低优先级省略渲染
	if !strings.Contains(pack, "候选账本") || !strings.Contains(pack, "未评估线索X") {
		t.Fatal("strict 下候选账本 open 项必须保留（三态归位门输入）")
	}
	if !strings.Contains(pack, "组织级教训") || !strings.Contains(pack, "教训C：最新教训") {
		t.Fatal("strict 下教训块保底最近 2 条")
	}
	if strings.Contains(pack, "### 最近时间线") {
		t.Fatal("时间线维持省略（可查回）")
	}
	// legacy 模式全量不回退
	pack2 := o.buildContextPackMode(p, "s4", false)
	if !strings.Contains(pack2, "### 最近时间线") {
		t.Fatal("legacy 模式时间线在场")
	}
}
