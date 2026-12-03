package crypto

import (
	"bytes"
	"testing"
)

// v8.3.1 核对轮（后端审计：crypto 0% 覆盖——AES-GCM 加解密与密钥生成零直接用例）。
func TestV831AESGCRoundTrip(t *testing.T) {
	key, err := LoadOrCreateKey(t.TempDir()+"/secret.key")
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("主密钥应 32 字节，实际 %d", len(key))
	}
	plain := []byte("llm-api-key-secret-值with中文")
	enc, err := Encrypt(key, string(plain))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(enc), plain) {
		t.Fatal("密文不得含明文")
	}
	dec, err := Decrypt(key, enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec != string(plain) {
		t.Fatalf("往返应一致: %q", dec)
	}
	// 跨密钥解密必须失败（GCM 认证）
	key2, _ := LoadOrCreateKey(t.TempDir()+"/secret.key")
	if _, err = Decrypt(key2, enc); err == nil {
		t.Fatal("跨密钥解密应失败（GCM 认证标签）")
	}
}
