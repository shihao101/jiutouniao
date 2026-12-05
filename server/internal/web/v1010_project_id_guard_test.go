package web

import (
	"testing"
)

// BUG-V101-008 回归（历史 BUG-CAND-15）：项目 ID 白名单校验——
// 参与 fs 路径拼接的 PathValue 必须过 validProjectID（JT- 前缀 + 十六进制）；
// 穿越/编码/绝对路径形态全部拒绝（fail-closed）。
func TestV1010ValidProjectID(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"JT-A3E2A8D206", true},
		{"JT-108121C2C1", true},
		{"jt-a3e2a8d206", false}, // 前缀大小写敏感（真实 ID 均大写）
		{"JT-", false},
		{"", false},
		{"../evil", false},
		{"JT-../../etc", false},
		{"JT-ZZZZ", false},   // 非十六进制
		{"JT-AB CD", false},  // 含空格
		{"/etc/passwd", false},
		{"JT-" + string(make([]byte, 80)), false}, // 超长
		{"P-UI10", true},        // 遗留格式（存量项目兼容）
		{"P-SBX10-290536", true},
		{"P-../x", false},       // 遗留前缀同样禁穿越
		{"P-a b", false},
		{"P-", false},
	}
	for _, c := range cases {
		if got := validProjectID(c.in); got != c.want {
			t.Errorf("validProjectID(%q)=%v want %v", c.in, got, c.want)
		}
	}
}
