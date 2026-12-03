package engine

import "testing"

// v8.7.0 G1.1：T0 八类深度门槛启用——min_depth=2 且 min_depth_enforced=true。
// 防假阴性：T0 类 ruled_out 终态必须 depth ≥ D2（差分对照含阴性对照）。
func TestV870T0DepthGateEnforced(t *testing.T) {
	tax := defaultClassTaxonomy()
	n := 0
	for _, c := range tax.Classes {
		if c.Tier != "T0" {
			continue
		}
		n++
		if !c.MinDepthEnforced {
			t.Errorf("T0 类 %q min_depth_enforced 应为 true（防假阴性）", c.Name)
		}
		if c.MinDepth < 2 {
			t.Errorf("T0 类 %q min_depth 应 ≥2（差分对照），实际 %d", c.Name, c.MinDepth)
		}
	}
	if n != 8 {
		t.Fatalf("T0 类应 8 个，实际 %d", n)
	}
}

// EXT 五个已 enforced 类不回退。
func TestV870ExtDepthGateUnchanged(t *testing.T) {
	tax := defaultClassTaxonomy()
	for _, c := range tax.Classes {
		if c.Tier == "EXT" && c.Name != "文件上传" && c.Name != "业务逻辑" && c.Name != "组件/CVE" && c.Name != "配置加固" && c.Name != "提示注入/AI" {
			if !c.MinDepthEnforced || c.MinDepth < 2 {
				t.Errorf("EXT 类 %q 深度门不应回退", c.Name)
			}
		}
	}
}
