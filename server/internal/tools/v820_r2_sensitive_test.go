package tools

import "testing"

// v8.2.0 R2（三视角审计·红队 A1）：敏感面判定归一化与降级收紧——
// ① shell 引号拼接词法归一后再匹配（cat /etc/shad”ow 不得漏报）；
// ② 敏感清单补 .env 与引擎 config.json；③ 敏感面降级目标 L1→L2（engine 档经 R1 同源库 fail-closed）。
func TestV820R2SensitiveNormalization(t *testing.T) {
	e := newTestExecutor(t)
	cases := map[string]string{
		// 引号拼接变体：归一化后必须命中 /etc/shadow 敏感特征
		"cat /etc/shad''ow": L2High,
		`cat /etc/sha""dow`: L2High,
		"cat /etc//shadow":  L2High,
		// 新增敏感特征：.env 与引擎自身配置（宁严勿松，路径变体全覆盖）
		"cat /root/jiutouniao/.env": L2High,
		"cat .env":                  L2High,
		"cat /app/config.json":      L2High,
		"cat ../config.json":        L2High,
		// 原有敏感面从 L1 收紧为 L2
		"cat /etc/shadow":   L2High,
		"cat ../secret.key": L2High,
		// 归一化不得误伤：普通只读仍为 L0
		"cat /etc/hostname": L0ReadOnly,
		"nmap -sV target":   L0ReadOnly,
	}
	for cmd, want := range cases {
		if got := e.ClassifyRisk(cmd); got != want {
			t.Errorf("%q: 期望 %s，实际 %s", cmd, want, got)
		}
	}
}
