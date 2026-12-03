package engine

// v8.8.0 Skills 内容指纹与查重回归测试（方案《九头鸟智能体深度优化改造方案》§7.3）：
//   - 完全重复（规范化正文全等）确定性识别；
//   - 近似重复（4-gram Jaccard ≥ 0.92）识别；
//   - 仓库守卫：真实技能库零完全重复（治理基线）。

import (
	"os"
	"strings"
	"testing"
)

func v888WriteSkill(t *testing.T, dir, id, title, body string) {
	t.Helper()
	raw := "---\nid: \"" + id + "\"\ntitle: \"" + title + "\"\ntags: \"测试\"\n---\n" + body
	if err := os.WriteFile(dir+"/"+id+".md", []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestV888SkillExactDupDetected 完全重复：两 id 同规范化正文 → exact 记录。
func TestV888SkillExactDupDetected(t *testing.T) {
	dir := t.TempDir()
	body := "# 差分扫描\n\n## 矩阵\n对每个端点做 无token/无效token 差分，阳性对照 /login。\n"
	v888WriteSkill(t, dir, "dup-a", "差分扫描器", body)
	v888WriteSkill(t, dir, "dup-b", "差分扫描器副本", "# 差分扫描\n\n- ## 矩阵\n-  对每个端点做 无token/无效token 差分，阳性对照 /login。\n\n")
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	dups := reg.DuplicateReport()
	if len(dups) == 0 || dups[0].Kind != skillDupExact {
		t.Fatalf("完全重复应被识别（排版差异不漂移指纹）: %+v", dups)
	}
	if !containsPair(dups, skillDupExact, "dup-a", "dup-b") {
		t.Fatalf("应报告 dup-a↔dup-b: %+v", dups)
	}
}

// TestV888SkillDistinctNoDup 不同方法正文 → 零记录。
func TestV888SkillDistinctNoDup(t *testing.T) {
	dir := t.TempDir()
	v888WriteSkill(t, dir, "sk-a", "差分扫描器", "# 差分\n\n无 token/无效 token 差分矩阵，阳性对照判定。")
	v888WriteSkill(t, dir, "sk-b", "端口指纹", "# 指纹\n\nBanner 与 TLS 证书链指纹聚合，七桶归类。")
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dups := reg.DuplicateReport(); len(dups) != 0 {
		t.Fatalf("不同方法不应报重复: %+v", dups)
	}
}

// TestV888SkillNearDupDetected 近似重复：正文 95% 相同仅个别判据差异 → near 记录。
func TestV888SkillNearDupDetected(t *testing.T) {
	dir := t.TempDir()
	base := strings.Repeat("# 差分扫描矩阵\n\n对每个端点做无 token 与无效 token 差分，阳性对照取登录入口，阴性对照取随机路径，差异判定走响应体长度与状态码双轨，判定后按类登记覆盖单元并附证据指针，收口前逐行核对矩阵完备性。", 3)
	v888WriteSkill(t, dir, "near-a", "差分 A", base)
	v888WriteSkill(t, dir, "near-b", "差分 B", strings.Replace(base, "双轨，判定后", "三轨，判定后", 1))
	reg, err := LoadSkills(dir)
	if err != nil {
		t.Fatal(err)
	}
	dups := reg.DuplicateReport()
	if !containsPair(dups, skillDupNear, "near-a", "near-b") {
		t.Fatalf("近似重复应被识别: %+v", dups)
	}
}

// TestV888SkillRepoNoExactDup 仓库守卫：真实技能库零完全重复（治理基线断言）。
func TestV888SkillRepoNoExactDup(t *testing.T) {
	reg, err := LoadSkills("../../../skills")
	if err != nil {
		t.Fatal(err)
	}
	var exact []SkillDup
	for _, d := range reg.DuplicateReport() {
		if d.Kind == skillDupExact {
			exact = append(exact, d)
		}
	}
	if len(exact) != 0 {
		t.Fatalf("真实技能库存在完全重复（应抽公共技能或改写）: %+v", exact)
	}
}

func containsPair(dups []SkillDup, kind, a, b string) bool {
	for _, d := range dups {
		if d.Kind == kind && (d.A == a && d.B == b || d.A == b && d.B == a) {
			return true
		}
	}
	return false
}
