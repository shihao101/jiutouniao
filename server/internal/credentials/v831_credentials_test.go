package credentials

import (
	"os"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// v8.3.1 核对轮（后端审计：credentials 0% 覆盖——Mask 掩码与仓库往返零直接用例）。
func TestV831MaskRules(t *testing.T) {
	if Mask("ab") != "***" {
		t.Fatalf("≤4 字符应全掩: %q", Mask("ab"))
	}
	if got := Mask("admin123"); !strings.HasPrefix(got, "ad") || !strings.HasSuffix(got, "23") || !strings.Contains(got, "***") {
		t.Fatalf(">4 字符应保首2末2: %q", got)
	}
	if Mask("") != "" {
		t.Fatal("空串原样")
	}
}

func TestV831StoreRoundTrip(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// 32 字节 hex 主密钥（enabled 前提）
	key := strings.Repeat("ab", 32)
	os.Setenv("CREDENTIALS_MASTER_KEY", key)
	defer os.Unsetenv("CREDENTIALS_MASTER_KEY")
	svc, err := New(st)
	if err != nil {
		t.Fatal(err)
	}
	if !svc.enabled {
		t.Fatal("设置主密钥后应 enabled")
	}
	meta, err := svc.Put(Input{ProjectID: "P1", Kind: "basic", Identity: "admin", Secret: "Sup3rS3cret!", Target: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(meta.Username, "Sup3rS3cret!") {
		t.Fatalf("元数据掩码不得含明文: %+v", meta)
	}
	sec, err := svc.Get("P1", meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sec == nil || sec.Value != "Sup3rS3cret!" {
		t.Fatalf("往返应一致: %+v", sec)
	}
}
