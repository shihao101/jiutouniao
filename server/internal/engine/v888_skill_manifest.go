package engine

// v8.8.0 Skills 内容指纹与查重（方案《九头鸟智能体深度优化改造方案》§7.3 技能标准化）：
// 建立 Skill Manifest 内容指纹单一事实源——计算内容指纹，识别完全重复与近似重复，
// 为「通用方法抽公共 Skill / 技术栈专属留专业 Skill」的去重治理提供确定性检测基座
//（方案 §7.3：不建议仅为减少文件数量合并大文件——本检测只识别重复，不做自动合并）。
// 检测口径：
//   - 完全重复：规范化正文（全角→半角、去空白/标点差异、小写）哈希全等；
//   - 近似重复：规范化正文 4-gram 集合 Jaccard ≥ 0.92（同族技能共享骨架时逐字差异极小）。
// 检测结果启动日志告警 + 仓库守卫测试断言零完全重复（近似重复列为治理提示，不阻断）。

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// skillDupKind 重复形态。
const (
	skillDupExact = "exact" // 完全重复（规范化正文全等）
	skillDupNear  = "near"  // 近似重复（4-gram Jaccard ≥ 0.92）
)

// skillNearDupThreshold 近似重复判定阈值：0.92（同族技能骨架共享但判据/参数表不同的
// 合理近似不应低于该值——阈值取自治理脚本人工校准基线，宁漏勿误）。
const skillNearDupThreshold = 0.92

// skillNormBody 指纹规范化：全角→半角、剥离全部空白与标点差异、小写——同文异排版
//（空行/列表符/引号差异）不产生指纹漂移。连字符一并剥离：markdown 列表符属排版
//（CVE-2024 类编号由数字位承载，指纹用途为查重而非检索，不受影响）。
func skillNormBody(body string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(body) {
		if r >= 0xFF00 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r >= 0x4E00 && r <= 0x9FFF, r >= 0x3040 && r <= 0x30FF, // 汉字/假名/片假名
			r == '.', r == '_', r == '/':
			b.WriteRune(r)
		}
	}
	return b.String()
}

// skillContentFingerprint 单技能内容指纹（规范化正文 sha256 前 12 位）。
func (r *SkillRegistry) contentFingerprint(s *Skill) string {
	n := skillNormBody(s.Body)
	if n == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:])[:12]
}

// SkillDup 一条重复记录。
type SkillDup struct {
	Kind string // exact / near
	A    string
	B    string
}

// DuplicateReport 全库查重：完全重复（规范化正文全等）+ 近似重复（4-gram Jaccard）。
// 结果按 A/B 字典序稳定排序（确定性输出，便于守卫测试与治理审计 diff）。
func (r *SkillRegistry) DuplicateReport() []SkillDup {
	if r == nil || len(r.skills) < 2 {
		return nil
	}
	ids := make([]string, 0, len(r.skills))
	for id := range r.skills {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	fps := map[string]string{}
	norms := map[string]string{}
	grams := map[string]map[string]bool{}
	for _, id := range ids {
		s := r.skills[id]
		fps[id] = r.contentFingerprint(s)
		norms[id] = skillNormBody(s.Body)
		grams[id] = charShingles(norms[id], 4)
	}
	var out []SkillDup
	exactSeen := map[string]string{} // 指纹 → 首个 id
	for _, id := range ids {
		if fp := fps[id]; fp != "" {
			if first, dup := exactSeen[fp]; dup {
				out = append(out, SkillDup{Kind: skillDupExact, A: first, B: id})
				continue
			}
			exactSeen[fp] = id
		}
	}
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			a, b := ids[i], ids[j]
			if fps[a] != "" && fps[a] == fps[b] {
				continue // 完全重复已记录，不再重复报近似
			}
			if j := jaccard(grams[a], grams[b]); j >= skillNearDupThreshold {
				out = append(out, SkillDup{Kind: skillDupNear, A: a, B: b})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].A != out[j].A {
			return out[i].A < out[j].A
		}
		return out[i].B < out[j].B
	})
	return out
}

// charShingles n-gram 集合（滑窗，n≤0 或串过短时退化为单字符集）。
func charShingles(norm string, n int) map[string]bool {
	set := map[string]bool{}
	rs := []rune(norm)
	if n <= 1 || len(rs) < n {
		for _, r := range rs {
			set[string(r)] = true
		}
		return set
	}
	for i := 0; i+n <= len(rs); i++ {
		set[string(rs[i:i+n])] = true
	}
	return set
}

// jaccard 集合相似度 |A∩B|/|A∪B|（空集对空集=1，空集对非空=0）。
func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}
