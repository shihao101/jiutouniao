package engine

// v9.5.0 P1-01 DomainRepository（方案 V1.0 §8.1/§8.4 R6）：
// 规范领域模型（EndpointRecord/AuditEventRecord）+ 统一读写接口——所有引擎只经
// Repository 读写规范事实源；旧 Store 作为 Adapter 承载（渐进迁移，不大规模迁库）。
// AuditEvent 覆盖授权决策（Gateway.Authorize 写入），追加写入，关联 ID 贯通
//（project/task/engine/action/correlation）。

import (
	"fmt"
	"time"

	"jiutouniao/internal/store"
)

// DomainRepository 共享领域数据统一读写接口（引擎侧唯一事实源入口）。
type DomainRepository struct {
	st *store.Store
}

// NewDomainRepository 构建 Repository（旧 Store 作为 Adapter）。
func NewDomainRepository(st *store.Store) *DomainRepository {
	return &DomainRepository{st: st}
}

// ---------- Endpoint（§8.2：可复用接口实体，与 CoverageCell 测试单元分离） ----------

// UpsertEndpoint 写入/更新规范化端点（host+path+method 归一键）。
func (r *DomainRepository) UpsertEndpoint(e *store.EndpointRecord) (string, error) {
	return r.st.UpsertEndpointRecord(e)
}

// ListEndpoints 项目端点清单。
func (r *DomainRepository) ListEndpoints(projectID string) ([]*store.EndpointRecord, error) {
	return r.st.ListEndpointRecords(projectID)
}

// ---------- AuditEvent（§8.4：追加写入，关联 ID 贯通） ----------

// AppendAudit 追加审计事件（决策/状态变化/沙箱生命周期；不允许静默修改历史）。
func (r *DomainRepository) AppendAudit(e *store.AuditEventRecord) (string, error) {
	return r.st.AddAuditEvent(e)
}

// ListAuditEvents 项目审计事件清单（按时间升序）。
func (r *DomainRepository) ListAuditEvents(projectID string) ([]*store.AuditEventRecord, error) {
	return r.st.ListAuditEvents(projectID)
}

// auditEventByGate Gateway.Authorize 决策事件构造（correlation 贯通）。
func auditEventByGate(projectID, taskID, engineID, action, decision, reasonCode string) *store.AuditEventRecord {
	cid := fmt.Sprintf("corr-%d", time.Now().UnixNano())
	return &store.AuditEventRecord{
		ProjectID: projectID, TaskID: taskID, EngineID: engineID,
		Action: action, Decision: decision, ReasonCode: reasonCode,
		PolicyVersion: "v9.5.0", CorrelationID: cid, Actor: "engine-gateway",
	}
}
