package engine

import (
	"testing"
	"time"

	"jiutouniao/internal/store"
)

// v8.2.0 S12（三视角审计·实战低优先四项）：
// ① 黑板注入 confirmed 优先（tentative 新事实不再挤出 confirmed 高价值事实）；
// ② hostRe TLD 清单补齐 eu/id/mx/tr/pl/club/shop/tech/wiki；
// ③ ROE ack 肯定词表扩充（ok/好的/可以/没问题/是的不再误判拒绝）；
// ④ S2 步骤检查词边界（S2-1 不再被 S2-10/S2-11 子串满足）。
func TestV820S12MiscBatch(t *testing.T) {
	// ① 黑板注入序
	_, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-S12", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	old := time.Now().Add(-24 * time.Hour)
	_, _ = st.UpsertFact(&store.FactRecord{ProjectID: p.ID, Key: "绕过路径", Value: "X-Forwarded-Host 绕过鉴权", Confidence: "confirmed", CreatedAt: old, UpdatedAt: old})
	for i := 0; i < 30; i++ {
		now := time.Now().Add(time.Duration(i) * time.Minute)
		_, _ = st.UpsertFact(&store.FactRecord{ProjectID: p.ID, Key: "temp" + string(rune('a'+i%26)), Value: "试探无果", Confidence: "tentative", CreatedAt: now, UpdatedAt: now})
	}
	facts, _ := st.ListFacts(p.ID, 0)
	sortFactsConfirmedFirst(facts)
	if facts[0].Confidence != "confirmed" {
		t.Fatalf("confirmed 事实必须置顶（注入窗口内），实际首位 %s", facts[0].Confidence)
	}

	// ② hostRe TLD
	for _, host := range []string{"app.example.eu", "web.corp.id", "mx-test.example.mx", "srv.example.tr", "host.example.pl", "shop.example.club", "mall.example.shop", "dev.example.tech", "wiki.example.wiki"} {
		if firstHostIn("访问 "+host) == "" {
			t.Fatalf("hostRe 应识别 %s（TLD 清单缺口）", host)
		}
	}

	// ③ ack 肯定词（经 roeAckAnswer 判定函数）
	for _, ans := range []string{"OK", "好的", "可以", "没问题", "是的", "yes", "确认", "同意", "ok，开始吧"} {
		if !roeAckAffirmative(ans) {
			t.Fatalf("肯定回答 %q 不应判拒", ans)
		}
	}
	for _, ans := range []string{"不行", "拒绝", "no", "还没有"} {
		if roeAckAffirmative(ans) {
			t.Fatalf("否定回答 %q 不应判肯", ans)
		}
	}

	// ④ S2-1 词边界（S2-10/S2-11 不再顶替 S2-1）
	if !stepTagPresent("S2-1 准备\nS2-10 收尾\nS2-11 归档", "S2-1") {
		t.Fatal("存在独立 S2-1 应检出")
	}
	if stepTagPresent("S2-10 收尾\nS2-11 归档", "S2-1") {
		t.Fatal("仅 S2-10/S2-11 不得满足 S2-1 检查（词边界）")
	}
}
