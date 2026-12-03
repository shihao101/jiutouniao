package config

// v9.3.1 配置暴露面守卫（方案 §4.1：治理旗标缺省 true，显式 false 仅用于事故回滚——
// 回滚通道必须对操作者可见）：config.go Guard 全部布尔旗标必须出现在 config.example.json
// guard 节（新旗标漏暴露即此守卫拦截）。历史 17 旗标漂移（v6-v9.2 引入未暴露）已于
// v9.3.1 补齐，本测试防再漂移。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestV930ExampleConfigExposesAllGuardFlags(t *testing.T) {
	goSrc, err := os.ReadFile(filepath.Join("..", "..", "..", "server", "internal", "config", "config.go"))
	if err != nil {
		// 测试工作目录为 server/internal/config——仓库根相对路径兜底
		goSrc, err = os.ReadFile("internal/config/config.go")
		if err != nil {
			t.Skipf("config.go 不可达: %v", err)
		}
	}
	exPath := filepath.Join("..", "..", "..", "config.example.json")
	if _, err := os.Stat(exPath); err != nil {
		exPath = filepath.Join("..", "..", "config.example.json")
		if _, err := os.Stat(exPath); err != nil {
			t.Skipf("config.example.json 不可达")
		}
	}
	exRaw, err := os.ReadFile(exPath)
	if err != nil {
		t.Fatal(err)
	}
	var ex struct {
		Guard map[string]any `json:"guard"`
	}
	if err := json.Unmarshal(exRaw, &ex); err != nil {
		t.Fatal(err)
	}
	reFlag := regexp.MustCompile(`\*bool\s+\x60json:"(\w+)"`)
	guardKeys := map[string]bool{}
	for _, m := range reFlag.FindAllStringSubmatch(string(goSrc), -1) {
		if strings.HasPrefix(m[1], "enforce_") || strings.HasPrefix(m[1], "require_") {
			guardKeys[m[1]] = true
		}
	}
	var missing []string
	for k := range guardKeys {
		if _, ok := ex.Guard[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("guard 旗标未暴露进 config.example.json（事故回滚通道不可见）: %v", missing)
	}
}

// TestV961SandboxParamsExposed v9.6.1：容器级沙箱参数暴露守卫（操作者可见）。
func TestV961SandboxParamsExposed(t *testing.T) {
	exPath := filepath.Join("..", "..", "..", "config.example.json")
	if _, err := os.Stat(exPath); err != nil {
		exPath = filepath.Join("..", "..", "config.example.json")
	}
	raw, err := os.ReadFile(exPath)
	if err != nil {
		t.Skip("config.example.json 不可达")
	}
	for _, key := range []string{"sandbox_required", "sandbox_image", "sandbox_network"} {
		if !strings.Contains(string(raw), `"`+key+`"`) {
			t.Fatalf("沙箱参数 %s 未暴露进 config.example.json", key)
		}
	}
}
