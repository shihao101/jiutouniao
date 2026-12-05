package engine

import (
	"os"
	"strings"
	"testing"
)

// TestV871CoreDisciplinePlacement v8.7.1 G1（v10.1.2 更新契约）：深度发现纪律落位守护——
// 通用核不承载扣扳机纪律，S4/S5 附加段承载发现质量与验证深度不变量（v10.1.2 改为原则式
// 表述：单候选 ≤6 请求、时延 3 次取中位、TDI 分档、8 轮硬顶、depth_extend、清单外探索、
// 目标级轮转优先），防回流。合规红线以「授权与影响边界」节承载。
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
	for _, kw := range []string{"6 个请求", "3 次测量", "TDI", "8 轮", "depth_extend", "needs_follow_up", "清单外", "目标级轮转优先"} {
		if !strings.Contains(string(s4seg), kw) {
			t.Fatalf("S4/S5 附加段缺 %q（v10.1.2 原则式不变量）", kw)
		}
	}
	if !strings.Contains(string(core), "## 授权与影响边界") || !strings.Contains(string(core), "DoS") || !strings.Contains(string(core), "ROE") {
		t.Fatalf("通用核授权与影响红线必须保留")
	}
}
