package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.0 C3（提速降本方案）：高频工具回执结构化——nuclei/httpx JSON 行解析为
// 「结论摘要+原始落盘指针」；fail-open（非 JSON 原样透传）；guard 开关回退；
// 摘要仍走 wrapResult untrusted 标签（隔离不绕过）。
func TestV830C3NucleiStructured(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-C3", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	lines := []string{
		`{"matcher-status":true,"template-id":"CVE-2024-1234","info":{"name":"Test RCE","severity":"critical"},"host":"http://t.example.edu.cn","matched-at":"http://t.example.edu.cn/x","type":"http"}`,
		`{"matcher-status":true,"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"host":"http://t.example.edu.cn","matched-at":"http://t.example.edu.cn/","type":"http"}`,
		`{"matcher-status":false,"template-id":"not-matched","info":{"name":"Nope","severity":"high"},"host":"http://t.example.edu.cn"}`,
		strings.Repeat("noise ", 80),
		"非 JSON 行原样存在",
		`{"matcher-status":true,"template-id":"CVE-2024-5678","info":{"name":"Second RCE","severity":"high"},"host":"http://t.example.edu.cn","matched-at":"http://t.example.edu.cn/y","type":"http"}`,
		`{"matcher-status":true,"template-id":"cve-2020-1","info":{"name":"Third","severity":"medium"},"host":"http://t.example.edu.cn","matched-at":"http://t.example.edu.cn/z","type":"http"}`,
	}
	out := strings.Join(lines, "\n")
	got := o.structurizeReceipt(p, "nuclei -l l.txt -jle", out)
	if !strings.Contains(got, "[nuclei 结构化回执]") || !strings.Contains(got, "CVE-2024-1234") || !strings.Contains(got, "critical") {
		t.Fatalf("应产出结构化摘要: %s", got)
	}
	if strings.Contains(got, "not-matched") {
		t.Fatal("matcher-status=false 不应进摘要")
	}
	// 原始输出落盘指针
	if m := strings.Index(got, ".tool-output/receipt-"); m < 0 {
		t.Fatalf("应有原始落盘指针: %s", got)
	} else {
		rel := got[m : m+strings.Index(got[m:], "（")]
		rel = strings.TrimSuffix(strings.TrimSpace(rel), "（")
		if _, err := os.Stat(filepath.Join(o.workspaceRoot(p.ID), rel)); err != nil {
			t.Fatalf("落盘文件应存在: %s (%v)", rel, err)
		}
	}
}

func TestV830C3FailOpenAndSwitch(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-C3B", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	// 非 JSON 工具输出原样透传
	raw := "plain text output\nno json here"
	if got := o.structurizeReceipt(p, "nmap -sV t", raw); got != raw {
		t.Fatal("非适配工具应原样透传")
	}
	if got := o.structurizeReceipt(p, "nuclei -jle t", raw); got != raw {
		t.Fatal("解析失败的 JSON 应 fail-open 原样透传")
	}
	// 开关回退
	off := false
	o.cfg.Engine.ReceiptStructured = &off
	j := `{"matcher-status":true,"template-id":"x","info":{"name":"N","severity":"high"},"host":"h"}`
	if got := o.structurizeReceipt(p, "nuclei -jle t", j); got != j {
		t.Fatal("开关 off 应原样透传")
	}
}
