package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.4（ContextSlim 集成）：cslim 适配器——ffuf/gobuster/nmap/sqlmap/semgrep/grep
// 非 JSON 工具输出经 cslim compress --mode <映射> 语义压缩（anomaly 100% 保留离群点）；
// cslim 不可用/解析失败 → fail-open 回退既有 TruncateSmart（能力零损）；
// guard.engine.receipt_cslim 三态开关回退。

// writeMockCslim 构造 stub cslim 脚本（返回确定性压缩结果——不依赖真实 cslim 安装）。
func writeMockCslim(t *testing.T, dir string) string {
	t.Helper()
	script := filepath.Join(dir, "mock-cslim")
	content := "#!/bin/sh\n# mock: 读取 stdin 输出确定性压缩摘要\ncat > /dev/null\necho '[anomaly Summary: 5000 total, 3 outliers kept]'\necho '- [200] https://t.example.com/admin (5432B)'\necho '- [200] https://t.example.com/backup.sql (88213B)'\n"
	if err := os.WriteFile(script, []byte(content), 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestV834CslimAdapterFfuf(t *testing.T) {
	mockDir := writeMockCslim(t, t.TempDir())
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-CS", Target: "https://t.example.com/"}
	_ = st.SaveProject(p)
	o.cslimPath = filepath.Join(mockDir, "mock-cslim") // 注入 mock 路径

	raw := strings.Repeat(`{"results":[{"url":"https://t.com/pathN","status":403,"length":200}]}`, 40) + "\n" +
		`{"results":[{"url":"https://t.com/admin","status":200,"length":5432}]}`
	got := o.structurizeReceipt(p, "ffuf -w w.txt -u https://t.com/FUZZ -o json -oj", raw)
	if !strings.Contains(got, "anomaly Summary") || !strings.Contains(got, "backup.sql") {
		t.Fatalf("ffuf 输出应经 cslim anomaly 压缩并保留离群点: %s", truncateRunes(got, 200))
	}
}

func TestV834CslimFailOpen(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-CS2", Target: "https://t.example.com/"}
	_ = st.SaveProject(p)
	// cslim 路径不存在 → fail-open 原样
	o.cslimPath = "/nonexistent/cslim"
	raw := "ffuf plain output\nno json"
	if got := o.structurizeReceipt(p, "ffuf -w w -u t", raw); got != raw {
		t.Fatal("cslim 不可用应 fail-open 原样透传")
	}
	// cslim 输出解析失败 → fail-open
	mockBad := filepath.Join(t.TempDir(), "bad-cslim")
	os.WriteFile(mockBad, []byte("#!/bin/sh\ncat > /dev/null\nexit 1\n"), 0o750)
	o.cslimPath = mockBad
	raw2 := strings.Repeat("x", 2000)
	if got := o.structurizeReceipt(p, "ffuf -w w -u t", raw2); got != raw2 {
		t.Fatal("cslim 失败应 fail-open 原样透传")
	}
	// 开关 off → 原样
	off := false
	o.cfg.Engine.ReceiptCslim = &off
	o.cslimPath = filepath.Join(t.TempDir(), "mock-cslim")
	writeMockCslim(t, filepath.Join(t.TempDir(), ""))
	if got := o.structurizeReceipt(p, "ffuf -w w -u t", raw2); got != raw2 {
		t.Fatal("开关 off 应回退既有行为")
	}
}

func TestV834CslimModeMapping(t *testing.T) {
	m := cslimModeFor("ffuf")
	if m != "anomaly" {
		t.Fatalf("ffuf→anomaly，实际 %s", m)
	}
	if cslimModeFor("nmap") != "nmap" || cslimModeFor("sqlmap") != "sqlmap" {
		t.Fatal("nmap/sqlmap 直映")
	}
	if cslimModeFor("semgrep") != "sast" || cslimModeFor("grep") != "grep" {
		t.Fatal("sast/grep 映射")
	}
	if cslimModeFor("curl") != "" {
		t.Fatal("非映射工具应返回空（不调 cslim）")
	}
}
