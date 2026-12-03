package engine

// v9.7.2 交叉核对回归测试（方案 V1.1 §3.4「Permit 被撤销后不可执行」+ §9.4 Kill 传播）：
//   V3 项目熔断 → 全部 active Permit 事务内批量 revoked——修复前熔断只取消任务图，
//      permits 桶的 active 许可 5 分钟时效内仍可消费（Kill 不传播到执行凭据）。

import (
	"context"
	"strings"
	"testing"
)

func TestV3KillRevokesPermits(t *testing.T) {
	o, _, p := v970Orch(t)
	// 签发两张 active Permit
	_, pm1, _ := o.approver.RequestWithPermit(context.Background(), p.ID, "s4",
		"curl -s https://t.example.com/a", "L1")
	_, pm2, _ := o.approver.RequestWithPermit(context.Background(), p.ID, "s4",
		"curl -s https://t.example.com/b", "L1")
	if pm1 == "" || pm2 == "" {
		t.Fatal("前置：两张 Permit 应签发")
	}
	// 熔断 → 撤销全部 active Permit
	o.RevokePermitsOnKill(p.ID)
	for _, pm := range []string{pm1, pm2} {
		pr, _ := o.store.GetPermit(pm)
		if pr.Status != "revoked" {
			t.Fatalf("V3 熔断后 Permit %s 应 revoked，实得 %s", pm, pr.Status)
		}
		if errTxt := o.approver.ValidateAndConsumePermit(pm, pr.ActionDigest); errTxt == "" ||
			!strings.Contains(errTxt, "REVOKED") {
			t.Fatalf("V3 revoked Permit 消费必须拒绝: %s", errTxt)
		}
	}
}
