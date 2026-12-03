package engine

// v8.5.0 S4（P2-11）规范假设集与假设密度——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §二 S4。
// 深度类的 ruled_out 终态前置：已按规范假设集闭合 ≥ density_min 族且每条阴性假设有证据文件。
// 规范集来源 skills/hypotheses/<类名归一>.json（生产）与 canonicalHypothesesHook（测试注入）；
// 文件缺失的类跳过密度门。v8.7.0 G1.5：T0 六类已配轻量规范集（3 族）——敏感文件备份泄露/未授权cms管理面/cors/csrf/点击劫持/开放重定向；其余 T0 探针类阴性终态仍由 MCG 探针语义与基线降档治理。

import (
	"encoding/json"
	"os"
	"strings"
)

// CanonicalHypotheses 类的规范假设集。
type CanonicalHypotheses struct {
	Class      string   `json:"class"`
	DensityMin float64  `json:"density_min"`
	Families   []string `json:"families"`
}

// canonicalHypothesesHook 测试注入钩子（非 nil 时短路文件加载）。
var canonicalHypothesesHook func(class string) *CanonicalHypotheses

// canonicalHypothesesFile 类名 → 规范假设集文件路径（归一化类名去路径分隔符）。
func canonicalHypothesesFile(class string) string {
	base := normCovText(class)
	return "skills/hypotheses/" + strings.NewReplacer("/", "", "\\", "").Replace(base) + ".json"
}

// canonicalHypothesesFor 类的规范假设集；缺失/损坏返回 nil（密度门跳过）。
func canonicalHypothesesFor(class string) *CanonicalHypotheses {
	if canonicalHypothesesHook != nil {
		return canonicalHypothesesHook(class)
	}
	raw, err := os.ReadFile(canonicalHypothesesFile(class))
	if err != nil {
		return nil
	}
	var ch CanonicalHypotheses
	if err := json.Unmarshal(raw, &ch); err != nil || len(ch.Families) == 0 {
		return nil
	}
	if ch.DensityMin <= 0 {
		ch.DensityMin = 0.8
	}
	return &ch
}

// hypothesisDensity 假设密度：规范族中被假设闭合（result=positive/negative）的占比。
// undetermined 假设不计数——未定性不是结论。
func hypothesisDensity(hyps []map[string]any, can *CanonicalHypotheses) (int, float64) {
	if can == nil || len(can.Families) == 0 {
		return 0, 1
	}
	closedFamilies := map[string]bool{}
	for _, h := range hyps {
		fam, _ := h["family"].(string)
		res, _ := h["result"].(string)
		fn := normCovText(fam)
		if fn == "" {
			continue
		}
		rn := normCovText(res)
		if rn == "positive" || rn == "negative" {
			closedFamilies[fn] = true
		}
	}
	closed := 0
	for _, f := range can.Families {
		if closedFamilies[normCovText(f)] {
			closed++
		}
	}
	return closed, float64(closed) / float64(len(can.Families))
}
