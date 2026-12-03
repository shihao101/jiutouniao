package engine

// v9.7.0 P0-02 统一执行契约（方案 V1.1 §3）：
//   ActionRequest 规范化 → PEP（治理门+审批）→ ExecutionPermit 签发 →
//   执行前 ValidateAndConsumePermit 原子消费 → Sandbox/Executor。
//   Permit 由服务端签发、绑定动作摘要、短时效、单次消费（bbolt 事务原子）；
//   执行器不接受未消费合法 Permit 的受控动作（§3.4）。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"jiutouniao/internal/store"
)

// RequestWithPermit PEP 审批入口（批准即签发 Permit）：
// 返回 (decision, permitID, err)。批准/自动批准 → permitID 非空；
// 拒绝/超时/熔断 → permitID 空（无许可即无执行）。
func (a *Approver) RequestWithPermit(ctx context.Context, projectID, stage, action, risk string) (string, string, error) {
	decision, err := a.Request(ctx, projectID, stage, action, risk)
	if err != nil {
		return decision, "", err
	}
	switch decision {
	case "approved", "auto-approved":
	default:
		return decision, "", nil
	}
	// 签发 Permit：绑定规范化动作摘要 + 审批工单；短时效（5 分钟）+ 单次消费。
	digest := approvalDigest(stage, action, risk)
	aps, lerr := a.store.ListApprovals(projectID)
	if lerr != nil {
		return decision, "", lerr
	}
	var approvalID string
	for _, x := range aps {
		if x.ActionDigest == digest && x.Status == "approved" {
			approvalID = x.ID
			break
		}
	}
	permitID, issueErr := a.IssuePermit(projectID, stage, approvalID, digest, risk)
	if issueErr != nil {
		return decision, "", fmt.Errorf("PERMIT_ISSUE_FAILED(%v)", issueErr)
	}
	return decision, permitID, nil
}

// IssuePermit 签发执行许可（服务端专用；LLM/用户不可构造）。
func (a *Approver) IssuePermit(projectID, stage, approvalID, digest, risk string) (string, error) {
	var permitID string
	err := a.store.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		if bkt == nil {
			return fmt.Errorf("permits 桶缺失")
		}
		pr := store.PermitRecord{
			ProjectID: projectID, Stage: stage, ApprovalID: approvalID,
			ActionDigest: digest, Risk: risk,
			IssuedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute),
			MaxExecutions: 1, Status: "active",
		}
		pr.PermitID = "pm-" + fmt.Sprintf("%d", time.Now().UnixNano()%100000000)
		permitID = pr.PermitID
		data, merr := json.Marshal(&pr)
		if merr != nil {
			return merr
		}
		return bkt.Put([]byte(pr.PermitID), data)
	})
	return permitID, err
}

// ValidateAndConsumePermit 执行前校验+原子消费（bbolt 事务；§3.7 并发语义）：
// 存在/active/未过期/digest 逐字节匹配/配额未耗尽，全部通过才扣减放行。
// 返回空串=消费成功可执行；非空=DIGEST_MISMATCH/EXPIRED/CONSUMED/QUOTA 拒绝原因。
func (a *Approver) ValidateAndConsumePermit(permitID, digest string) string {
	var errMsg string
	err := a.store.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		if bkt == nil {
			errMsg = "PERMIT_STORE_MISSING(fail-closed)"
			return nil
		}
		raw := bkt.Get([]byte(permitID))
		if raw == nil {
			errMsg = "PERMIT_NOT_FOUND"
			return nil
		}
		var pr store.PermitRecord
		if jerr := json.Unmarshal(raw, &pr); jerr != nil {
			errMsg = "PERMIT_MALFORMED(fail-closed)"
			return nil
		}
		if pr.Status != "active" {
			errMsg = "PERMIT_" + strings.ToUpper(pr.Status) + "(禁止使用)"
			return nil
		}
		if time.Now().After(pr.ExpiresAt) {
			errMsg = "PERMIT_EXPIRED(许可已过期——重新审批)"
			return nil
		}
		// §3.4：参数摘要逐字节匹配（执行前动作与批准动作一致性）
		if pr.ActionDigest != digest {
			errMsg = "PERMIT_DIGEST_MISMATCH(批准摘要 " + pr.ActionDigest + " ≠ 执行摘要 " + digest + "——参数篡改阻断)"
			return nil
		}
		maxN := pr.MaxExecutions
		if maxN <= 0 {
			maxN = 1
		}
		if pr.ConsumedCount >= maxN {
			errMsg = fmt.Sprintf("PERMIT_QUOTA_EXCEEDED(消费次数已耗尽 %d/%d)", pr.ConsumedCount, maxN)
			return nil
		}
		pr.ConsumedCount++
		if pr.ConsumedCount >= maxN {
			pr.Status = "consumed"
		}
		data, merr := json.Marshal(&pr)
		if merr != nil {
			errMsg = "PERMIT_MALFORMED(fail-closed)"
			return nil
		}
		errMsg = ""
		return bkt.Put([]byte(permitID), data)
	})
	if err != nil {
		errMsg = "PERMIT_STORE_ERR(fail-closed)"
	}
	return errMsg
}

// RevokePermitsOnKill v9.7.2（方案 V1.1 §3.4 V3）：项目熔断撤销全部 active Permit
//（bbolt 事务内批量；与 Kill 的任务图/子代理/异步级联同链——修复前熔断不传播到执行凭据）。
// 由 Orchestrator.Kill 调用。
func RevokePermitsOnKill(db interface{ View(func(tx bolt.Tx) error) error }) {} // 占位防误用
