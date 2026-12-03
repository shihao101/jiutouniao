package engine

import (
	"strconv"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 S2（三视角审计·实战 A-1）：ROE/授权范围全文注入——原 cappedText(1500) 静默截断
// 使第 1500 字后的红线对模型不存在（引擎无工具可读回项目档案字段）。
func TestV820S2RoeFullInjection(t *testing.T) {
	// 多行 ROE：每行 30 rune × 100 行 = 3000 rune，旧口径截到 1500
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		b.WriteString(strings.Repeat("0", 20) + strconv.Itoa(i) + " 禁止扫描第" + strconv.Itoa(i) + "网段\n")
	}
	long := b.String()
	got := roeFullText(long)
	if !strings.Contains(got, "禁止扫描第100网段") {
		t.Fatal("ROE 全文必须注入（第 1500 字后内容不得丢失）")
	}
	if strings.Contains(got, "余略见项目档案") {
		t.Fatal("不得再出现静默截断标注")
	}
	// 理论超硬限：显式标注而非静默
	huge := strings.Repeat("X", 25000)
	got2 := roeFullText(huge)
	if !strings.Contains(got2, "红线未完整注入") {
		t.Fatal("超硬限必须显式标注未完整")
	}
	// 短文本原样（续行缩进）
	if got3 := roeFullText("禁止 A\n禁止 B"); !strings.Contains(got3, "\n  禁止 B") {
		t.Fatalf("多行应缩进续行: %q", got3)
	}
}

func TestV820S2RoePackInjection(t *testing.T) {
	o, _ := v48Orchestrator(t)
	long := strings.Repeat("禁令内容行。\n", 400) // 4800 rune > 1500 旧上限
	p := &store.Project{ID: "P-S2", ROE: long, Target: "https://t.example.edu.cn/"}
	pack := o.buildContextPackMode(p, "s4", false)
	if !strings.Contains(pack, "禁令内容行。") || !strings.Contains(pack, "ROE 红线（全文）") {
		t.Fatal("上下文包必须包含 ROE 全文")
	}
}
