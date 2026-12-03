package engine

import (
	"encoding/json"
	"os"
	"testing"
)

// v8.7.0 G1.5：T0 六类轻量规范假设集落地（3 族、density_min=0.8，与既有 9 文件同风格）。
// 直接校验仓库真实文件（相对 engine 包 ../../skills/hypotheses/）。
func TestV870T0HypothesisFilesExist(t *testing.T) {
	cases := map[string]string{
		"敏感文件/备份泄露":  "敏感文件备份泄露",
		"未授权/CMS管理面":  "未授权cms管理面",
		"CORS":         "cors",
		"CSRF":         "csrf",
		"点击劫持":        "点击劫持",
		"开放重定向":       "开放重定向",
	}
	for display, slug := range cases {
		if got := canonicalHypothesesFile(display); got != "skills/hypotheses/"+slug+".json" {
			t.Fatalf("类 %q 文件路径解析不符: %s", display, got)
		}
		raw, err := os.ReadFile("../../../" + canonicalHypothesesFile(display))
		if err != nil {
			t.Errorf("T0 类 %q 规范假设集缺失: %v", display, err)
			continue
		}
		var ch CanonicalHypotheses
		if err := json.Unmarshal(raw, &ch); err != nil {
			t.Errorf("T0 类 %q 假设集 JSON 损坏: %v", display, err)
			continue
		}
		if len(ch.Families) != 3 {
			t.Errorf("T0 类 %q 应 3 族（轻量版），实际 %d", display, len(ch.Families))
		}
		if ch.DensityMin != 0.8 {
			t.Errorf("T0 类 %q density_min 应 0.8（与既有文件同源），实际 %v", display, ch.DensityMin)
		}
		if ch.Class != display {
			t.Errorf("T0 类 %q 文件 class 字段应为展示名，实际 %q", display, ch.Class)
		}
	}
}
