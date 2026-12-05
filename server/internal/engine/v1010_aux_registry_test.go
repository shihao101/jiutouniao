package engine

import (
	"testing"

	"jiutouniao/internal/config"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// BUG-V101-011 回归（模型分层落地前提）：auxClientFor 的 aux_model 命中多模型注册表时
// 必须返回注册表客户端（多供应商部署下默认端点不可用时辅助线不再整体失效）；
// 未命中保持旧口径（默认客户端+模型名）；未配置回退项目主模型。
func TestV1010AuxClientRegistryRouting(t *testing.T) {
	o := &Orchestrator{cfg: &config.Config{}}
	o.cfg.ApplyDefaultsForTest()
	stub := llm.NewMock()
	o.clients = map[string]llm.Client{"m-aux-1": stub}
	o.models = map[string]string{"m-aux-1": "cheap-model"}
	o.defModel = ""

	p := &store.Project{ID: "P-AUX", ModelID: ""}

	// ① aux_model 为注册表 ID → 注册表客户端 + 注册表模型名
	o.cfg.LLM.AuxModel = "m-aux-1"
	c, name := o.auxClientFor(p)
	if c != stub {
		t.Fatalf("aux_model 命中注册表时应返回注册表客户端")
	}
	if name != "cheap-model" {
		t.Fatalf("应返回注册表模型名，got %q", name)
	}

	// ② aux_model 非注册表 ID → 旧口径（默认客户端 + 原样模型名）
	o.cfg.LLM.AuxModel = "cheap-legacy-name"
	c2, name2 := o.auxClientFor(p)
	if c2 != o.LLM() {
		t.Fatalf("未命中注册表应回退默认客户端")
	}
	if name2 != "cheap-legacy-name" {
		t.Fatalf("旧口径应原样返回模型名，got %q", name2)
	}

	// ③ 未配置 aux → 与主模型一致
	o.cfg.LLM.AuxModel = ""
	_, name3 := o.auxClientFor(p)
	if name3 != "" && name3 == "cheap-model" {
		t.Fatalf("未配置 aux 不应路由到 aux 注册表模型")
	}
}
