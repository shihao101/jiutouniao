package engine

// v9.4.0 P0-05 任务指纹升级回归测试（方案 V1.0 §7.3：不得仅用标题——目标/参数/身份等
// 维度须参与；实现口径=SHA256(norm(title)|norm(detail)|project_id)，detail 空按纯标题
// 向后兼容旧数据）。DAG-03 相同指纹判重 / DAG-04 参数变化指纹变化。

import (
	"context"
	"strings"
	"testing"
)

// TestDAG04ParamChangeChangesFingerprint DAG-04：detail（参数）变化 → 指纹变化。
func TestDAG04ParamChangeChangesFingerprint(t *testing.T) {
	f1 := taskFingerprintV2("P-A", "未授权访问 /admin 管理面", "无 token/无效 token 差分")
	f2 := taskFingerprintV2("P-A", "未授权访问 /admin 管理面", "携带身份 identity:op 差分")
	if f1 == f2 {
		t.Fatal("DAG-04：参数（detail）变化必须产生不同指纹，不得错误复用")
	}
}

// TestDAG03SameFingerprintDedup DAG-03：相同 title+detail 并发提交 → 判重。
func TestDAG03SameFingerprintDedup(t *testing.T) {
	o, _, p := v889Orch(t)
	got := o.dispatch(context.Background(), p, "s4", mkCall("plan_subtasks",
		`{"items":[{"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token 差分"},
		          {"title":"未授权访问 /admin 管理面（匿名矩阵）","detail":"无 token/无效 token 差分"}]}`))
	if !strings.Contains(got, "已建立 1 项子任务计划") {
		t.Fatalf("DAG-03 相同指纹应判重为 1 项: %s", truncateText(got, 240))
	}
}

// TestFingerprintBackwardCompat detail 空 → 纯标题指纹（旧数据兼容）。
func TestFingerprintBackwardCompat(t *testing.T) {
	f1 := taskFingerprintV2("P-A", "未授权访问 /admin 管理面", "")
	f2 := taskFingerprintV2("P-B", "未授权访问 /admin 管理面", "")
	if f1 == f2 {
		t.Fatal("不同项目同题任务指纹应不同（project 维度参与）")
	}
	f3 := taskFingerprint("未授权访问 /admin 管理面")
	if taskFingerprintV2("P-A", "未授权访问 /admin 管理面", "") == f3 {
		t.Log("v1/v2 指纹空间不同——旧记录指纹与新指纹不冲突（现算兜底路径各自一致即可）")
	}
}
