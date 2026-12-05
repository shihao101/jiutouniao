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

// ---------- v10.0.1（P1-03）：全领域对象统一读写（引擎唯一事实源入口） ----------

// UpsertAsset 资产登记（去重/范围状态归一）。
func (r *DomainRepository) UpsertAsset(a *store.Asset) (string, error) { return r.st.AddAsset(a) }

// ListAssets 项目资产清单。
func (r *DomainRepository) ListAssets(projectID string) ([]*store.Asset, error) {
	return r.st.ListAssets(projectID)
}

// AddFinding 发现登记。
func (r *DomainRepository) AddFinding(f *store.Finding) (string, error) { return r.st.AddFinding(f) }

// ListFindings 项目发现清单。
func (r *DomainRepository) ListFindings(projectID string) ([]*store.Finding, error) {
	return r.st.ListFindings(projectID)
}

// AddEvidence 证据登记。
func (r *DomainRepository) AddEvidence(e *store.EvidenceRecord) (string, error) {
	return r.st.AddEvidence(e)
}

// UpsertCoverage 覆盖单元写回。
func (r *DomainRepository) UpsertCoverage(c *store.CoverageEntry) (*store.CoverageEntry, error) {
	return r.st.UpsertCoverage(c)
}

// ListCoverage 覆盖清单。
func (r *DomainRepository) ListCoverage(projectID string) ([]*store.CoverageEntry, error) {
	return r.st.ListCoverage(projectID)
}

// AddSubtask 子任务登记。
func (r *DomainRepository) AddSubtask(t *store.Subtask) (string, error) {
	return r.st.AddSubtask(t)
}

// ListSubtasks 子任务清单。
func (r *DomainRepository) ListSubtasks(projectID string) ([]*store.Subtask, error) {
	return r.st.ListSubtasks(projectID)
}

// ListAttackGraphs 项目攻击图清单（v10.0.2 P1-02 统一读）。
func (r *DomainRepository) ListAttackGraphs(projectID string) ([]*store.AttackGraphRecord, error) {
	return r.st.ListAttackGraphs(projectID)
}

// SaveAttackGraph 攻击图写回。
func (r *DomainRepository) SaveAttackGraph(g *store.AttackGraphRecord) (string, error) {
	return r.st.AddAttackGraph(g)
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
