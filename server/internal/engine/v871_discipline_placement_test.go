package engine

import (
	"os"
	"strings"
	"testing"
)

// TestV871CoreDisciplinePlacement v8.7.1 G1：深度与广度纪律落位守护——通用核不含
// 执行纪律（非扣扳机阶段不背射击条令），S4/S5 附加段承载全文，防回流。
func TestV871CoreDisciplinePlacement(t *testing.T) {
	core, err := os.ReadFile("../../../prompts/loop-core.md")
	if err != nil {
		t.Skipf("仓库文件不可达: %v", err)
	}
	s4seg, err := os.ReadFile("../../../prompts/loop-core-s4.md")
	if err != nil {
		t.Skipf("仓库文件不可达: %v", err)
	}
	if strings.Contains(string(core), "## 深度与广度纪律") {
		t.Fatalf("通用核不应承载深度与广度纪律（应在 loop-core-s4.md）")
	}
	for _, kw := range []string{"深度与广度纪律", "广度优先轮转", "≤6 请求/候选", "五轨深挖"} {
		if !strings.Contains(string(s4seg), kw) {
			t.Fatalf("S4/S5 附加段缺 %q", kw)
		}
	}
	if !strings.Contains(string(core), "## 合规前提") {
		t.Fatalf("通用核合规红线必须保留")
	}
}
