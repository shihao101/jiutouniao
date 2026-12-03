// v10.0.0（方案 01-WEB-UI-V1.0 §6.3）：统一数据类型定义——与后端真实契约一一对应
// （字段名/枚举与 internal/store/store.go、internal/web/server.go 投影一致；
//  后端无字段不定义，禁止 any 掩盖接口不一致）。

/**
 * @typedef {Object} Project
 * @property {string} id
 * @property {string} target
 * @property {boolean} authorized
 * @property {string} status  running/paused/finished/killed/failed
 * @property {string} [roe_acknowledged_at]
 * @property {Object<string, {status: string, progress: number}>} stage_states
 */

/**
 * @typedef {Object} Subtask
 * @property {string} id
 * @property {string} stage
 * @property {string} title
 * @property {string} [detail]
 * @property {'created'|'running'|'waiting'|'finished'|'failed'} status
 * @property {string} created_at
 * @property {string} [updated_at]
 */

/**
 * @typedef {Object} Approval
 * @property {string} id
 * @property {'pending'|'approved'|'rejected'|'cancelled'|'expired'} status
 * @property {'L0'|'L1'|'L2'|'L3'} risk
 * @property {'manual'|'auto'} mode
 * @property {string} stage
 * @property {string} action
 * @property {string} [action_digest]   // sha256 前 12 位（stage|action|risk）
 * @property {string} [auth_version]    // 授权版本快照（scope|roe_ack|profile）
 * @property {string} [expires_at]      // 审批有效期
 * @property {string} [decided_by]
 * @property {string} [decided_at]
 * @property {string} requested_at
 */

/**
 * @typedef {Object} Permit  // GET /api/projects/{id}/permits 只读投影
 * @property {string} permit_id     // pm- 前缀
 * @property {string} stage
 * @property {string} [approval_id]
 * @property {string} action_digest
 * @property {string} [risk]
 * @property {string} issued_at
 * @property {string} expires_at    // 5 分钟短时效
 * @property {number} max_executions
 * @property {number} consumed_count
 * @property {'active'|'consumed'|'expired'|'revoked'} status
 */

/**
 * @typedef {Object} RedTeamTask  // GET /api/projects/{id}/rt-cards 只读投影
 * @property {string} id    // rt- 前缀
 * @property {'persistence'|'lateral'|'privesc'|'impact'} category
 * @property {string} target
 * @property {'pending_approval'|'active'|'consumed'|'cancelled'} status
 * @property {string} [max_impact]          // 原文
 * @property {'readonly'|'probe'|'write'|'exec'} [max_impact_level]  // 解析级
 * @property {string[]} [allowed_actions]   // 允许动作白名单
 * @property {number} max_execution_count   // 配额（0 视为 1）
 * @property {number} consumed_count        // 已消费（原子扣减）
 * @property {string} [time_window]
 * @property {string} [not_before]
 * @property {string} [expires_at]
 * @property {string} [evidence_req]
 * @property {string} [stop_condition]
 * @property {string} [approval_id]
 * @property {string} created_at
 */

/**
 * @typedef {Object} IdentityRecord  // GET /api/projects/{id}/identities 只读投影
 * @property {string} id
 * @property {string} name
 * @property {string} kind
 * @property {string} state_label  // 七态标注（引擎 IdentityStateLabel）
 * @property {string} [role]
 * @property {string} [tenant]
 * @property {string} [target_ref]
 * @property {string} [credential_ref]  // 仅引用，不落明文
 * @property {string} [source]
 * @property {string} [auth_method]
 * @property {string} [note]
 * @property {string} acquired_at
 * @property {string} [expires_at]
 * @property {string} [updated_by]
 */

/**
 * @typedef {Object} AuditEventRecord  // GET /api/projects/{id}/audit-events 只读投影
 * @property {string} id  // ae- 前缀
 * @property {string} [task_id]
 * @property {string} [engine_id]
 * @property {string} [action_id]
 * @property {string} [action]
 * @property {'ALLOW'|'DENY'|'WAIT_APPROVAL'|'STATE_CHANGE'} [decision]
 * @property {string} [reason_code]     // RT-* / OK / …
 * @property {string} [policy_version]
 * @property {string} [correlation_id]
 * @property {string} [actor]
 * @property {string} created_at
 */

/**
 * @typedef {Object} EvidenceRecord  // detail.evidence
 * @property {string} id
 * @property {string} stage
 * @property {'command'|'file'|'finding'|'approval'|'stage'} type
 * @property {string} input
 * @property {string} [output]
 * @property {string} [risk]
 * @property {string} [approved_by]  // auto / 人工ID / permit-gate
 * @property {number} [exit_code]
 * @property {number} [duration_ms]
 * @property {string} created_at
 */

export {}
