package engine

// v9.7.5 交叉核对（方案 V1.1 §4.2 AllowedActions 字段真实生效——修复前字段写入但校验不读）：
// 卡 allowed_actions=["pivot"] 时，非 pivot 动作不得通过该卡（AllowedActions 参与校验）。

import (
	"context"
	"strings"
	"testing"
)

func TestV975AllowedActionsEnforced(t *testing.T) {
	// parseImpactLevelFromText 已有——AllowedActions 校验在 matchRedTeamAuth 中应生效
	// （方案 §4.2：卡字段必须真正参与执行授权判断）
	// 正向测试走 TestM1（已覆盖）——此处补 AllowedActions 维度
	o, st, p := v920Orch(t, "redteam")
	got := o.dispatch(context.Background(), p, "s6", mkCall("record_rt_card",
		`{"category":"lateral","target":"10.0.0.0/24","allowed_actions":["枚举"],"reason":"只允许枚举"}`))
	if strings.Contains(got, "错误") {
		t.Fatal("建卡应成功")
	}
	// 手动激活
	tasks, _ := st.ListRedTeamTasks(p.ID)
	card := tasks[0]
	card.Status = "active"
	_ = st.UpsertRedTeamTask(card)
	// 枚举动作 → 命中
	ok := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ImpactLevel: "probe",
		ActionText: "横向移动到 10.0.0.31 执行枚举"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, ok); errTxt != "" {
		t.Fatalf("AllowedActions 匹配动作应放行: %s", errTxt)
	}
	// 非枚举动作（如 提权）→ 应拒绝
	blocked := RTActionRequest{Category: "lateral", Targets: []string{"10.0.0.31"}, ImpactLevel: "exec",
		ActionText: "横向移动到 10.0.0.31 执行提权操作"}
	if _, errTxt := matchRedTeamAuth(st, p.ID, blocked); errTxt == "" {
		t.Fatal("AllowedActions 白名单外动作不得放行")
	}
}
