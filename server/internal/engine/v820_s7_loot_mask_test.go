package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 S7（三视角审计·实战 F-1）：record_loot 掩码引擎校验——masked 由模型自报
// 不再放行：不含 *** 且命中 secret 模式时引擎代掩码（复用 credentials.Mask）+ 留痕。
func TestV820S7LootMaskGuard(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ID: "P-S7", Target: "https://t.example.edu.cn/"}
	_ = o.store.SaveProject(p)
	// 模型把明文口令当 masked 传入 → 引擎代掩码
	got := o.dispatch(testCtx(), p, "s5", mkCall("record_loot",
		`{"type":"凭据","target":"admin@target","masked":"Sup3rS3cretPass!","source":"config 泄露"}`))
	if !containsStr(got, "已登记") {
		t.Fatalf("登记应成功（代掩码后）: %s", got)
	}
	loots, _ := o.store.ListLoot(p.ID, 50)
	if len(loots) != 1 {
		t.Fatalf("应入库 1 条: %d", len(loots))
	}
	if strings.Contains(loots[0].Masked, "Sup3rS3cretPass!") {
		t.Fatalf("明文口令不得入库: %q", loots[0].Masked)
	}
	if !strings.Contains(loots[0].Masked, "***") {
		t.Fatalf("代掩码后必须含 ***: %q", loots[0].Masked)
	}
	// 正常掩码登记不受影响
	got2 := o.dispatch(testCtx(), p, "s5", mkCall("record_loot",
		`{"type":"凭据","target":"root@target","masked":"ro***ot","source":"爆破命中"}`))
	if !containsStr(got2, "已登记") {
		t.Fatalf("正常掩码登记应成功: %s", got2)
	}
	loots2, _ := o.store.ListLoot(p.ID, 50)
	var second *store.LootRecord
	for _, l := range loots2 {
		if l.Target == "root@target" {
			second = l
		}
	}
	if second == nil || second.Masked != "ro***ot" {
		t.Fatalf("正常掩码原样保留: %+v", loots2)
	}
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }
