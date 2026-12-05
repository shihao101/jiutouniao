package engine

// v10.0.2 P0-01（修复指令 §三 P0-01）：统一 ActionRequest、PEP、审批和 Permit。
//   摘要：完整 SHA-256（64 hex，不截断），规范化确定性序列化，固定字段顺序。
//   审批绑定：工单保存完整 ActionRequest 摘要（WithDigest），Permit 只绑定本请求
//   创建的工单（WithApprovalSink 直捕，禁止重新扫描相似审批完成绑定）。
//   签发强校验：ApprovalID 非空 + 工单存在 + 状态 approved + 摘要/项目/阶段一致 + 未过期。
//   消费强校验：Permit 有效 + 审批存在/approved/摘要一致/项目阶段一致 + ScopeROE 版本未变 + 配额。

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
	return a.RequestAction(ctx, &ActionRequest{ProjectID: projectID, Stage: stage, Command: action, Risk: risk})
}

// RequestAction v10.0.2（P0-01）：完整 ActionRequest 审批+签发——审批工单与 Permit
// 绑定同一完整摘要；签发前验证审批存在/approved/摘要一致/未过期；禁止空 ApprovalID。
// req 为指针：授权版本与执行档由服务端就地权威填充（调用方持同一副本，
// 执行前消费用 req.Digest() 即服务端口径——修复 v10.0.1 值传递导致的通道摘要断裂）。
func (a *Approver) RequestAction(ctx context.Context, req *ActionRequest) (string, string, error) {
	if req == nil {
		return "", "", fmt.Errorf("ACTION_REQUEST_REQUIRED(动作请求不能为空)")
	}
	// v10.0.2（P0-01）：授权版本与执行档由服务端权威填充——客户端声明值一律覆盖，
	// 摘要绑定的是服务端事实（防客户端伪造授权语境）。
	req.ScopeROEVersion = approvalAuthVersion(a.store, req.ProjectID)
	req.Profile = o_profileOfProject(a.store, req.ProjectID)
	var approvalID string
	decision, err := a.Request(ctx, req.ProjectID, req.Stage, req.Command, req.Risk,
		WithTool(req.Tool), WithDigest(req.Digest()), WithApprovalSink(func(id string) { approvalID = id }))
	if err != nil {
		return decision, "", err
	}
	switch decision {
	case "approved", "auto-approved":
	default:
		return decision, "", nil
	}
	// P0-01：禁止空 ApprovalID 签发（v10.0.1 缺陷——重新扫描匹配不到即空绑定继续签发）。
	if approvalID == "" {
		return decision, "", fmt.Errorf("PERMIT_ISSUE_REJECTED(审批工单标识缺失——禁止空绑定签发)")
	}
	permitID, issueErr := a.IssuePermitFor(req, approvalID)
	if issueErr != nil {
		return decision, "", fmt.Errorf("PERMIT_ISSUE_FAILED(%v)", issueErr)
	}
	return decision, permitID, nil
}

// IssuePermitFor v10.0.2（P0-01）：按完整 ActionRequest 签发 Permit（服务端专用；
// LLM/用户不可构造）。bbolt 事务内验证工单：存在/approved/摘要一致/项目阶段一致/未过期。
func (a *Approver) IssuePermitFor(req *ActionRequest, approvalID string) (string, error) {
	if strings.TrimSpace(approvalID) == "" {
		return "", fmt.Errorf("APPROVAL_ID_REQUIRED(禁止空 ApprovalID 签发)")
	}
	var permitID string
	err := a.store.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		if bkt == nil {
			return fmt.Errorf("permits 桶缺失")
		}
		// 签发前工单强校验（同一事务内读取，杜绝签发与校验间的窗口）
		apBkt := tx.Bucket([]byte("approvals"))
		if apBkt == nil {
			return fmt.Errorf("approvals 桶缺失")
		}
		var ap store.Approval
		if raw := apBkt.Get([]byte(approvalID)); raw == nil {
			return fmt.Errorf("APPROVAL_NOT_FOUND(工单不存在——禁止签发)")
		} else if jerr := json.Unmarshal(raw, &ap); jerr != nil {
			return fmt.Errorf("APPROVAL_MALFORMED(%v)", jerr)
		}
		if ap.Status != "approved" {
			return fmt.Errorf("APPROVAL_NOT_APPROVED(工单状态 %s——仅 approved 可签发)", ap.Status)
		}
		if ap.ActionDigest != req.Digest() {
			return fmt.Errorf("APPROVAL_DIGEST_MISMATCH(工单摘要与 ActionRequest 不一致——禁止签发)")
		}
		if ap.ProjectID != req.ProjectID || ap.Stage != req.Stage {
			return fmt.Errorf("APPROVAL_CROSS_BINDING(工单项目/阶段与请求不一致——禁止签发)")
		}
		if ap.ExpiresAt != nil && time.Now().After(*ap.ExpiresAt) {
			return fmt.Errorf("APPROVAL_EXPIRED(工单已过期——重新审批)")
		}
		pr := store.PermitRecord{
			ProjectID: req.ProjectID, Stage: req.Stage, ApprovalID: approvalID,
			ActionDigest: req.Digest(), Risk: req.Risk,
			TaskID: req.TaskID, ActionID: req.ActionID, ScopeROEVersion: req.ScopeROEVersion,
			CorrelationID: req.CorrelationID,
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

// ValidateAndConsumePermit v10.0.2（P0-01）执行前校验+原子消费：
// ① Permit 存在/active/未过期；② 绑定审批存在/approved/摘要与项目阶段一致；
// ③ ScopeROE 版本未变；④ 当前动作摘要逐字节一致；⑤ 配额未耗尽。任一失败拒绝。
// 返回空串=消费成功可执行；非空=结构化拒绝原因。
func (a *Approver) ValidateAndConsumePermit(permitID, digest string) string {
	// ScopeROE 版本新鲜度预检（事务外读取；版本变化为罕见管理操作，消费事务内做逐字节关键校验）
	if pr, gerr := a.store.GetPermit(permitID); gerr == nil && pr != nil && pr.ScopeROEVersion != "" {
		if cur := approvalAuthVersion(a.store, pr.ProjectID); cur != pr.ScopeROEVersion {
			return "PERMIT_AUTH_VERSION_CHANGED(授权版本 " + cur + " ≠ 签发版本 " + pr.ScopeROEVersion + "——Scope/ROE 变化须重新审批)"
		}
	}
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
			errMsg = "PERMIT_DIGEST_MISMATCH(批准摘要与执行摘要不一致——参数篡改阻断)"
			return nil
		}
		// v10.0.2（P0-01）：审批绑定验证——Permit 必须对应有效审批
		if pr.ApprovalID == "" {
			errMsg = "PERMIT_NO_APPROVAL_BINDING(许可未绑定审批——禁止消费)"
			return nil
		}
		apBkt := tx.Bucket([]byte("approvals"))
		var ap store.Approval
		if apBkt == nil {
			errMsg = "APPROVAL_STORE_MISSING(fail-closed)"
			return nil
		}
		apRaw := apBkt.Get([]byte(pr.ApprovalID))
		if apRaw == nil {
			errMsg = "PERMIT_APPROVAL_MISSING(绑定审批不存在——禁止消费)"
			return nil
		}
		if jerr := json.Unmarshal(apRaw, &ap); jerr != nil {
			errMsg = "PERMIT_APPROVAL_MALFORMED(fail-closed)"
			return nil
		}
		if ap.Status != "approved" {
			errMsg = "PERMIT_APPROVAL_" + strings.ToUpper(ap.Status) + "(绑定审批已非 approved——禁止消费)"
			return nil
		}
		if ap.ActionDigest != pr.ActionDigest {
			errMsg = "PERMIT_APPROVAL_DIGEST_MISMATCH(审批摘要与许可摘要不一致——绑定破坏阻断)"
			return nil
		}
		if ap.ProjectID != pr.ProjectID || ap.Stage != pr.Stage {
			errMsg = "PERMIT_CROSS_BINDING(审批与许可项目/阶段不一致——跨域阻断)"
			return nil
		}
		if ap.ExpiresAt != nil && time.Now().After(*ap.ExpiresAt) {
			errMsg = "PERMIT_APPROVAL_EXPIRED(绑定审批已过期——重新审批)"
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
