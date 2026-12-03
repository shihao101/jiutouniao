package engine

import (
	"strings"
	"testing"
)

// v8.2.0 S10（三视角审计·实战 E-1）：staged 技能索引同分退化修复——s4 有 100+ 个
// stage-fit 技能，同分排序退化为 ID 字典序 + cap30 截断把 waf-/xss-/ssrf-/upload- 等
// 后字典序族全部挤出索引（模型无法检索它不知道的技能）。同分改按 aliases/tags/title
// 与阶段主题词的命中计数二次排序，cap 内按族配额轮转。
func TestV820S10StagedIndexFamilyCoverage(t *testing.T) {
	reg, err := LoadSkills("../../../skills")
	if err != nil {
		t.Skipf("技能目录不可达（打包环境）: %v", err)
	}
	sel, ok := reg.IndexForStage("s4", 30)
	if !ok {
		t.Skip("低置信度回退（库小不触发 staged 截断）")
	}
	for _, fam := range []string{"ssrf-", "upload-", "waf-", "xss-"} {
		if !skillIndexHasFamily(sel, fam) {
			t.Fatalf("s4 staged 索引缺 %s 族（同分字典序截断把后族挤出）", fam)
		}
	}
}

func skillIndexHasFamily(idx, prefix string) bool {
	for _, ln := range strings.Split(idx, "\n") {
		if !strings.HasPrefix(ln, "- ") {
			continue
		}
		id := strings.TrimPrefix(ln, "- ")
		if i := strings.IndexAny(id, "：（"); i > 0 {
			id = id[:i]
		}
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}
