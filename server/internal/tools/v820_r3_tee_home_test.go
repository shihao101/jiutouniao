package tools

import "testing"

// v8.2.0 R3（三视角审计·红队 A2）：tee 本质是写命令——移出 L0 白名单；
// argIsOutsideWorkspace 拒绝 ~ 前缀（echo x | tee ~/payload.sh 不得 L0 写沙箱外）。
func TestV820R3TeeHomeEscape(t *testing.T) {
	e := newTestExecutor(t)
	cases := map[string]string{
		"echo x | tee ~/probe.nse": L1Write, // 原 L0：tee 白名单 + ~ 未拒 → 沙箱外任意写
		"tee ~/x.sh":               L1Write,
		"tee ~/../../etc/x":        L1Write,
		"tee out.txt":              L1Write, // 移出白名单后统一走审批（工作区内写仍可用）
	}
	for cmd, want := range cases {
		if got := e.ClassifyRisk(cmd); got != want {
			t.Errorf("%q: 期望 %s，实际 %s", cmd, want, got)
		}
	}
	if !argIsOutsideWorkspace("~/payload.sh") {
		t.Fatal("~ 前缀应判工作区外")
	}
	if argIsOutsideWorkspace("scan-results.txt") {
		t.Fatal("相对路径仍应在工作区内")
	}
}
