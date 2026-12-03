package engine

import (
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.2 D3：s5 上传登记承接提示门（提示级）——登记有文件但无承接 → 收口提示；
// guard.enforce_upload_registry 回退。
func TestV832D3UploadRegistryHint(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-D3", Target: "https://t.example.edu.cn/", Authorized: true,
		ROEAcknowledgedAt: "2026-11-29T00:00:00Z",
		StageStates: map[string]*store.StageState{"s5": {Status: "running"}}}
	_ = st.SaveProject(p)
	// 注入上传登记（webshell 上传文件形态——s5UploadRegistry 判据：位置/路径+指纹双特征行）
	// s5UploadRegistry 判据：deliverables/s5-*上传*.md 或 *落点*.md
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s5-上传落点登记.md", "## 上传登记\n\n- 位置: /var/www/html/probe.php | 指纹: md5 abcdef123456\n")
	issues := o.deterministicGate(p, "s5")
	found := false
	for _, it := range issues {
		if strings.Contains(it, "上传登记") && strings.Contains(it, "承接") {
			found = true
		}
	}
	if !found {
		t.Fatalf("上传登记无承接应出提示级文案: %v", issues)
	}
	off := false
	o.cfg.Guard.EnforceUploadRegistry = &off
	if issues := o.deterministicGate(p, "s5"); len(issues) > 0 {
		for _, it := range issues {
			if strings.Contains(it, "上传登记") && strings.Contains(it, "承接") {
				t.Fatalf("开关 off 应回退: %s", it)
			}
		}
	}
}
