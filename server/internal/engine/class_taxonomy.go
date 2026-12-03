package engine

// v8.5.0 G1/P1-7 类清单单一事实源——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G1/G2。
// 单一事实源文件 policies/class-taxonomy.json；文件缺失/损坏时回退内置默认表（与文件同源，
// 供测试与最小部署环境）。P0-4 classes 白名单校验、P1-8 结构化类判定、P2-12 深度门槛矩阵
// 全部消费本清单，禁止各自维护关键词表。

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
)

// ClassTaxonomyEntry 类清单条目。Tier：T0=每目标最低覆盖门槛类（MCG 必测）；
// EXT=扩展类（深度门槛矩阵与白名单用）。MinDepth/MinDepthEnforced：v8.5.0 S3（P2-12）
// 深度门槛矩阵——enforced 类的 ruled_out 终态要求 depth ≥ MinDepth，不足降级 needs_follow_up。
type ClassTaxonomyEntry struct {
	Name             string   `json:"name"`
	Tier             string   `json:"tier"`
	Aliases          []string `json:"aliases"`
	MinDepth         int      `json:"min_depth"`
	MinDepthEnforced bool     `json:"min_depth_enforced"`
}

// classTaxonomyOverride 测试注入钩子（非 nil 时短路文件/默认加载）。
var classTaxonomyOverride *ClassTaxonomy

// ClassTaxonomy 类清单顶层结构。
type ClassTaxonomy struct {
	Version string               `json:"version"`
	Classes []ClassTaxonomyEntry `json:"classes"`
}

// defaultClassTaxonomy 内置默认表（与 policies/class-taxonomy.json 同源）。
// T0 八类别名=v79 mcgT0Classes 关键词同源迁移；别名匹配口径=vuln_class 归一化后包含别名。
func defaultClassTaxonomy() *ClassTaxonomy {
	return &ClassTaxonomy{
		Version: "1.0.0",
		Classes: []ClassTaxonomyEntry{
			{Name: "敏感文件/备份泄露", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"信息泄露", ".env", "debug.log", ".git", "备份", "敏感文件", "敏感信息", "源码泄露"}},
			{Name: "注入探针", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"注入"}},
			{Name: "反射XSS探针", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"xss", "跨站脚本"}},
			{Name: "未授权/CMS管理面", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"未授权访问", "门控", "管理面", "actuator", "wp-json", "jsonapi", "graphql", "xmlrpc", "插件版本", "自述面"}},
			{Name: "CORS", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"cors", "跨源", "跨域"}},
			{Name: "CSRF", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"csrf"}},
			{Name: "点击劫持", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"点击劫持", "clickjacking", "xfo", "frame-ancestors", "framing"}},
			{Name: "开放重定向", Tier: "T0", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"开放重定向", "open redirect", "open-redirect", "openredirect", "url跳转", "url 跳转"}},
			{Name: "SSRF", Tier: "EXT", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"ssrf", "服务器端请求伪造"}},
			{Name: "XXE", Tier: "EXT", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"xxe", "xml外部实体"}},
			{Name: "反序列化", Tier: "EXT", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"反序列化", "deserial"}},
			{Name: "文件上传", Tier: "EXT", MinDepth: 1, Aliases: []string{"文件上传", "upload"}},
			{Name: "越权/IDOR", Tier: "EXT", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"越权", "idor", "bola", "访问控制"}},
			{Name: "认证/会话", Tier: "EXT", MinDepth: 2, MinDepthEnforced: true, Aliases: []string{"认证", "会话", "session", "登录", "口令", "密码", "凭据"}},
			{Name: "业务逻辑", Tier: "EXT", MinDepth: 2, Aliases: []string{"业务逻辑", "逻辑滥用", "竞态", "重放"}},
			{Name: "组件/CVE", Tier: "EXT", MinDepth: 1, Aliases: []string{"cve", "已知漏洞", "组件版本"}},
			{Name: "配置加固", Tier: "EXT", MinDepth: 1, Aliases: []string{"配置", "加固", "安全头", "headers", "tls", "传输"}},
			{Name: "提示注入/AI", Tier: "EXT", MinDepth: 1, Aliases: []string{"llm", "提示注入", "agent", "ai"}},
		},
	}
}

var (
	classTaxOnce   sync.Once
	classTaxLoaded *ClassTaxonomy
)

// loadClassTaxonomy 类清单加载（进程级缓存）：测试 override 优先，其后
// policies/class-taxonomy.json，缺失/损坏回退内置默认表。
func loadClassTaxonomy() *ClassTaxonomy {
	if classTaxonomyOverride != nil {
		return classTaxonomyOverride
	}
	classTaxOnce.Do(func() {
		tax := loadClassTaxonomyFromFile("policies/class-taxonomy.json")
		if tax == nil {
			// 终审 M-9：回退不得静默——CWD 不符或文件损坏时白名单/深度门会无声沿用旧表
			fmt.Fprintln(os.Stderr, "⚠ policies/class-taxonomy.json 未加载（相对路径依赖进程 CWD 或文件损坏），类清单回退内置默认表——请从仓库根目录启动或核对文件")
			tax = defaultClassTaxonomy()
		}
		classTaxLoaded = tax
	})
	return classTaxLoaded
}

// loadClassTaxonomyFromFile 从文件加载；任何错误返回 nil（调用方回退默认表）。
func loadClassTaxonomyFromFile(path string) *ClassTaxonomy {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var tax ClassTaxonomy
	if err := json.Unmarshal(raw, &tax); err != nil || len(tax.Classes) == 0 {
		return nil
	}
	return &tax
}

// taxonomyT0For vuln_class → T0 类名桥接：vuln_class 归一化后包含任一 T0 别名即命中
// （按清单顺序首个命中；结构化字段判定，不读 notes——G1 禁反推红线）。
func taxonomyT0For(tax *ClassTaxonomy, vulnClass string) string {
	vn := normCovText(vulnClass)
	if vn == "" {
		return ""
	}
	for _, c := range tax.Classes {
		if c.Tier != "T0" {
			continue
		}
		for _, a := range c.Aliases {
			an := normCovText(a)
			if an != "" && strings.Contains(vn, an) {
				return c.Name
			}
		}
	}
	return ""
}

// taxonomyHasClass 归一化类名是否在清单（白名单校验用）。返回清单展示名。
func taxonomyHasClass(tax *ClassTaxonomy, name string) string {
	n := normCovText(name)
	if n == "" {
		return ""
	}
	for _, c := range tax.Classes {
		if normCovText(c.Name) == n {
			return c.Name
		}
	}
	return ""
}

// taxonomyMinDepth 类的深度门槛：返回（最低梯级，是否强制）。未登记条目返回 0,false。
func taxonomyMinDepth(tax *ClassTaxonomy, className string) (int, bool) {
	n := normCovText(className)
	for _, c := range tax.Classes {
		if normCovText(c.Name) == n {
			return c.MinDepth, c.MinDepthEnforced
		}
	}
	return 0, false
}

// taxonomyT0Names T0 类名列表（白名单错误提示用）。
func taxonomyT0Names(tax *ClassTaxonomy) []string {
	out := []string{}
	for _, c := range tax.Classes {
		if c.Tier == "T0" {
			out = append(out, c.Name)
		}
	}
	return out
}
