package tools

import (
	"os"
	"path/filepath"
	"testing"
)

// v8.2.0 R9（三视角审计·红队 C1/C2）：路径沙箱符号链接与跨项目读——
// WriteFile/ReadFile 落点 EvalSymlinks 校验仍在项目工作区内；相对路径穿越参数否决 L0
// （shell 通道沙箱仅为 cwd 起点，cat ../secret.key 类读取不享受只读白名单）。
func TestV820R9SymlinkEscape(t *testing.T) {
	e := newTestExecutor(t)
	ws := e.workspaceDir("P9")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	// 经符号链接读工作区外文件（受害者文件在测试自有 TempDir，避免环境沙箱干扰）
	victim := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(victim, []byte("orig"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(ws, "lnk")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ReadFile("P9", "lnk"); err == nil {
		t.Fatal("符号链接读应拒绝")
	}
	// 经符号链接改写宿主文件
	if err := os.Symlink(victim, filepath.Join(ws, "wlnk")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WriteFile("P9", "wlnk", "root::0:0:..."); err == nil {
		t.Fatal("符号链接写应拒绝")
	}
	if b, rerr := os.ReadFile(victim); rerr == nil && string(b) != "orig" {
		t.Fatalf("宿主文件不得被改写: %q", b)
	}
	// 正常读写不受影响
	if _, err := e.WriteFile("P9", "deliverables/ok.md", "x"); err != nil {
		t.Fatal(err)
	}
}

func TestV820R9TraversalNotL0(t *testing.T) {
	e := newTestExecutor(t)
	if got := e.ClassifyRisk("cat ../JT-OTHER/report.md"); got == L0ReadOnly {
		t.Fatalf("相对路径穿越读取不应为 L0，实际 %s", got)
	}
	if got := e.ClassifyRisk("cat secret.key"); got == L0ReadOnly {
		t.Fatalf("敏感特征命中不应为 L0（R2 已覆盖，回归确认）")
	}
}
