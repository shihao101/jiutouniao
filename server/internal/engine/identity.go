package engine

// v8.9.0 统一身份与凭证模型（方案《九头鸟智能体深度优化改造方案》§5.1/§6.2/§13 v8.9 行）：
//   - identityUsable：带态注入前的身份有效性门（§5.1 有效性状态与当前任务使用许可）；
//   - record_identity / update_identity：身份台账工具（凭据引用非明文、状态流转留痕）；
//   - identityMatrixDraft：灰盒身份矩阵引擎投影交付物（§6.2 身份×端点授权观测）；
//   - identityLedgerBlock：s4/s5/s6 上下文身份台账块（引擎统计禁手写）；
//   - identityMatrixGapIssues：灰盒多身份项目身份维覆盖缺口门。

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

// identityKinds 方案 §5.1 身份能力层级白名单。
var identityKinds = map[string]bool{
	"anonymous": true, "authenticated": true, "low_privilege": true,
	"high_privilege": true, "service": true,
}

// identityStates 有效性状态白名单（状态机口径，§4.3 同源）。
var identityStates = map[string]bool{
	"active": true, "expired": true, "invalid": true, "revoked": true,
}

// identitySecretArgKeys 明文防泄漏：身份台账只收凭据引用，以下参数键一律拒绝。
var identitySecretArgKeys = []string{"secret", "password", "token", "cookie", "credential", "apikey", "api_key", "session"}

// IdentityStateLabel §5.1 七态标注单一映射源（kind×state → 展示态）：
// ANONYMOUS/AUTHENTICATED/LOW_PRIVILEGE/HIGH_PRIVILEGE/SERVICE_IDENTITY = kind+有效；
// EXPIRED/INVALID/REVOKED = state 维（ExpiresAt 到点自动降 EXPIRED）。
func IdentityStateLabel(i *store.IdentityRecord) string {
	if i == nil {
		return "UNKNOWN"
	}
	if i.State != "active" {
		switch i.State {
		case "expired":
			return "EXPIRED"
		case "invalid":
			return "INVALID"
		case "revoked":
			return "REVOKED"
		}
		return strings.ToUpper(i.State)
	}
	if i.ExpiresAt != nil && time.Now().After(*i.ExpiresAt) {
		return "EXPIRED"
	}
	switch i.Kind {
	case "anonymous":
		return "ANONYMOUS"
	case "authenticated":
		return "AUTHENTICATED"
	case "low_privilege":
		return "LOW_PRIVILEGE"
	case "high_privilege":
		return "HIGH_PRIVILEGE"
	case "service":
		return "SERVICE_IDENTITY"
	}
	return strings.ToUpper(i.Kind)
}

// identityUsable 身份有效性门：credential_ref 引用的身份台账记录存在失效声明时，
// 带态注入 fail-closed（EXPIRED=会话已过有效期；INVALID=身份已失效；REVOKED=已吊销）。
// 无台账记录 → 放行（向后兼容：存量凭据直用流程不受影响）；凭据已 revoked 由凭据仓库自行拦截。
func (o *Orchestrator) identityUsable(p *store.Project, credRef string) (bool, string) {
	return o.identityUsableFor(p, credRef, false)
}

// identityUsableFor 身份有效性门（带会话失效探测许可）：session_expiry_probe 显式旗标下，
// 全部关联身份仅为 EXPIRED（会话已过有效期）时放行——方案 §5.1：EXPIRED 身份的测试能力
// 恰是「会话失效与续期行为」，过期 token 应观测到 401/刷新跳转而非一律禁发；放行即留
// identity-expiry-probe 审计。INVALID/REVOKED（身份本身失效/已吊销）不因旗标放行。
func (o *Orchestrator) identityUsableFor(p *store.Project, credRef string, expiryProbe bool) (bool, string) {
	credRef = strings.TrimSpace(credRef)
	if credRef == "" {
		return true, ""
	}
	ids, err := o.store.ListIdentities(p.ID)
	if err != nil {
		// v8.9.2：台账读取失败按 fail-closed 拦截并给指引（此前静默空消息，调用方无从修复）
		return true, "身份有效性门：身份台账读取失败（fail-closed）——存储恢复后重试；若持续失败请检查项目数据完整性"
	}
	var hits []*store.IdentityRecord
	for _, x := range ids {
		if x.CredentialRef == credRef {
			hits = append(hits, x)
		}
	}
	if len(hits) == 0 {
		return false, "" // 无台账记录 → 放行（向后兼容：存量凭据直用流程不受影响）
	}
	// 任一关联身份有效即可用（多会话同凭据场景取最优态）
	allExpired := true
	for _, x := range hits {
		lab := IdentityStateLabel(x)
		if lab == "EXPIRED" {
			continue
		}
		if lab == "INVALID" || lab == "REVOKED" {
			allExpired = false
			continue
		}
		return false, "" // 有效身份在案 → 带态注入放行
	}
	// 全部失效：EXPIRED 且显式探测旗标 → 放行并留审计（§5.1 会话失效/续期行为测试）
	if expiryProbe && allExpired {
		o.log(p, "", fmt.Sprintf("🔬 会话失效探测放行（identity-expiry-probe）：凭据 %s 关联身份均为 EXPIRED——过期凭据按会话失效语义投递，观测（401/刷新跳转/续期行为）经 update_coverage identity_ref 登记", credRef))
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "",
			Type: "command", Input: "session_expiry_probe " + credRef,
			Output: "EXPIRED 身份显式探测放行（会话失效/续期行为测试，方案 §5.1）；观测须落身份维覆盖单元",
			Risk:   tools.L1Write, ApprovedBy: "identity-expiry-probe"})
		return false, ""
	}
	// 全部失效 → 拦截并给出修复路径
	lab := IdentityStateLabel(hits[0])
	probeHint := ""
	if lab == "EXPIRED" {
		probeHint = "确属会话失效/续期行为测试时，http_request/cred_command 携带 session_expiry_probe=true 显式旗标放行（观测落身份维单元）；"
	}
	msg := fmt.Sprintf("身份有效性门拦截：凭据 %s 关联的身份台账记录全部失效（%s：%s）——带态注入拒绝。"+probeHint+
		"修复路径：①重新获取身份后 update_identity 置回 active（附 reason 与新过期时间）；"+
		"②失效观测语义经 update_coverage identity_ref 单元声明；"+
		"③凭据已轮换时 store_credential 新凭据后 record_identity 重建台账。", credRef, hits[0].Name, lab)
	o.log(p, "", fmt.Sprintf("⛔ 身份有效性门（%s：%s）：凭据 %s 带态使用被拒绝", hits[0].Name, lab, credRef))
	_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "",
		Type: "approval", Input: "identity-validity " + credRef,
		Output: fmt.Sprintf("身份 %s 状态 %s，带态注入拒绝", hits[0].Name, lab),
		Risk:   tools.L1Write, ApprovedBy: "identity-validity-gate"})
	return true, msg
}

// toolRecordIdentity record_identity：登记身份台账（凭据引用非明文；自动关联证据）。
func (o *Orchestrator) toolRecordIdentity(p *store.Project, stageID string, args map[string]any) string {
	get := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	name := get("name")
	if name == "" {
		return "错误: name 必填（身份名，与凭据 identity 口径同源，多会话用 op/session-2 形态）"
	}
	kind := strings.ToLower(get("kind"))
	if !identityKinds[kind] {
		return "错误: kind 仅允许 anonymous/authenticated/low_privilege/high_privilege/service（方案 §5.1 五类能力层级）"
	}
	// v8.9.0 明文防泄漏：台账只收凭据引用（方案 §5.1 凭据引用而非明文凭据）
	for _, k := range identitySecretArgKeys {
		if _, present := args[k]; present {
			return fmt.Sprintf("错误: 身份台账不得接收明文凭据字段 %q——凭据一律先 store_credential 入加密仓库，台账以 credential_ref 引用（cred- 编号）；展示层掩码由引擎负责", k)
		}
	}
	credRef := get("credential_ref")
	if credRef != "" {
		if !strings.HasPrefix(credRef, "cred-") {
			return "错误: credential_ref 必须是凭据仓库 cred- 编号（先 store_credential 入库）"
		}
		if _, err := o.store.GetCredential(p.ID, credRef); err != nil {
			return "错误: credential_ref 引用的凭据不存在（" + credRef + "）——先 store_credential 入库再挂接身份台账"
		}
	}
	rec := &store.IdentityRecord{
		ProjectID: p.ID, Stage: stageID, Name: name, Kind: kind, State: "active",
		Role: get("role"), Tenant: get("tenant"), TargetRef: get("target_ref"),
		Source: get("source"), AuthMethod: strings.ToLower(get("auth_method")),
		CredentialRef: credRef, Note: truncateText(get("note"), 300),
	}
	if rec.Source == "" {
		rec.Source = "blackbox"
	}
	if raw := get("expires_at"); raw != "" {
		exp, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return "错误: expires_at 须为 RFC3339 格式（如 2026-12-31T18:00:00Z）"
		}
		rec.ExpiresAt = &exp
	}
	rec.EvidenceIDs = o.store.LastActionEvidenceIDs(p.ID, stageID, 5)
	id, err := o.store.AddIdentity(rec)
	if err != nil {
		return "错误: " + err.Error()
	}
	o.exportIdentitiesJSON(p)
	o.log(p, stageID, fmt.Sprintf("🪪 身份入库 %s（%s/%s，角色=%s 租户=%s 凭据=%s）",
		id, rec.Kind, IdentityStateLabel(rec), rec.Role, rec.Tenant, orDash(rec.CredentialRef)))
	_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
		Event: "身份登记", Detail: fmt.Sprintf("%s %s（%s，来源=%s，凭据=%s）", id, rec.Name, IdentityStateLabel(rec), rec.Source, orDash(rec.CredentialRef))})
	return fmt.Sprintf("已登记身份 %s（%s；kind=%s state=%s role=%s tenant=%s credential_ref=%s 证据=%s）。" +
		"带态测试经 http_request auth_ref / cred_command 使用；状态变化（过期/吊销/失效）必须 update_identity 留痕。",
		id, rec.Name, rec.Kind, IdentityStateLabel(rec), orDash(rec.Role), orDash(rec.Tenant), orDash(rec.CredentialRef),
		orDash(strings.Join(rec.EvidenceIDs, ",")))
}

// toolUpdateIdentity update_identity：状态流转（必填 reason，留痕时间线）。
func (o *Orchestrator) toolUpdateIdentity(p *store.Project, stageID string, args map[string]any) string {
	get := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	id := get("id")
	if id == "" {
		return "错误: id 必填（record_identity 返回的 idn- 编号）"
	}
	reason := get("reason")
	if reason == "" {
		return "错误: reason 必填——身份状态流转必须留痕（失效依据/重新验证方式）"
	}
	rec, err := o.store.GetIdentity(p.ID, id)
	if err != nil {
		return "错误: 未找到身份 " + id
	}
	state := strings.ToLower(get("state"))
	if state != "" {
		if !identityStates[state] {
			return "错误: state 仅允许 active/expired/invalid/revoked"
		}
		if state == rec.State {
			return fmt.Sprintf("错误: 身份 %s 已是 %s 状态，无变更", id, state)
		}
		rec.State = state
	}
	if raw := get("expires_at"); raw != "" {
		exp, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return "错误: expires_at 须为 RFC3339 格式"
		}
		rec.ExpiresAt = &exp
	}
	if v := get("credential_ref"); v != "" {
		if !strings.HasPrefix(v, "cred-") {
			return "错误: credential_ref 必须是凭据仓库 cred- 编号"
		}
		if _, err := o.store.GetCredential(p.ID, v); err != nil {
			return "错误: credential_ref 引用的凭据不存在（" + v + "）"
		}
		rec.CredentialRef = v
	}
	if v := get("note"); v != "" {
		rec.Note = truncateText(v, 300)
	}
	rec.UpdatedBy = fmt.Sprintf("%s（%s）", state, truncateText(reason, 80))
	if err := o.store.UpsertIdentity(rec); err != nil {
		return "错误: " + err.Error()
	}
	o.exportIdentitiesJSON(p)
	o.log(p, stageID, fmt.Sprintf("🪪 身份流转 %s → %s（%s）", id, IdentityStateLabel(rec), truncateText(reason, 60)))
	_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
		Event: "身份流转", Detail: fmt.Sprintf("%s %s → %s，依据: %s", id, rec.Name, IdentityStateLabel(rec), truncateText(reason, 120))})
	return fmt.Sprintf("身份 %s 已流转至 %s（凭据=%s）。失效身份的带态注入将被有效性门拦截；会话失效/续期行为测试请以 update_coverage 身份维单元声明。",
		id, IdentityStateLabel(rec), orDash(rec.CredentialRef))
}

// identityLedgerBlock s4/s5/s6 上下文身份台账块（引擎统计，禁手写；方案 §6.2 身份矩阵消费源）。
func (o *Orchestrator) identityLedgerBlock(p *store.Project) string {
	ids, err := o.store.ListIdentities(p.ID)
	if err != nil || len(ids) == 0 {
		return ""
	}
	stale, active := 0, 0
	var b strings.Builder
	b.WriteString("\n### 身份台账（v8.9.0 §5.1：引擎统计——带态测试按台账引用身份，状态变化必须 update_identity 留痕）\n")
	for _, x := range ids {
		lab := IdentityStateLabel(x)
		if lab == "EXPIRED" || lab == "INVALID" || lab == "REVOKED" {
			stale++
		} else {
			active++
		}
		fmt.Fprintf(&b, "- %s %s（%s，角色=%s 租户=%s 凭据=%s 来源=%s）\n",
			x.ID, x.Name, lab, orDash(x.Role), orDash(x.Tenant), orDash(x.CredentialRef), orDash(x.Source))
	}
	if stale > 0 {
		b.WriteString(fmt.Sprintf("- ⚠ 失效/过期身份 %d 个——其凭据带态注入已被有效性门拦截；会话失效/续期行为按 EXPIRED 语义测（%d 个有效身份可用）\n", stale, active))
	}
	covAll, _ := o.store.ListCoverage(p.ID)
	withID := 0
	for _, c := range covAll {
		if strings.TrimSpace(c.IdentityRef) != "" {
			withID++
		}
	}
	b.WriteString(fmt.Sprintf("- 身份维覆盖单元 %d/%d——灰盒身份矩阵（身份×端点授权观测）按 update_coverage identity_ref 逐身份登记（§6.2）\n", withID, len(covAll)))
	return b.String()
}

// identityMatrixDraft 灰盒身份矩阵引擎投影（deliverables/identity-matrix.engine.md 草稿，
// 台账×覆盖单元确定性生成，数字禁手写；方案 §6.2 灰盒关键交付物）。
func (o *Orchestrator) identityMatrixDraft(p *store.Project) string {
	ids, err := o.store.ListIdentities(p.ID)
	if err != nil || len(ids) == 0 {
		return ""
	}
	covAll, _ := o.store.ListCoverage(p.ID)
	byIdentity := map[string][]*store.CoverageEntry{}
	for _, c := range covAll {
		k := strings.TrimSpace(c.IdentityRef)
		if k == "" {
			k = "generic"
		}
		byIdentity[k] = append(byIdentity[k], c)
	}
	var b strings.Builder
	b.WriteString("# 身份矩阵（引擎投影——数字禁手写，人工核对后并入报告）\n\n")
	b.WriteString("> 口径：行=身份（方案 §5.1 七态），列=覆盖单元授权观测（§6.2 身份×端点）。" +
		"空=该身份下无登记单元；generic=未按身份区分的通用单元。\n\n")
	for _, x := range ids {
		lab := IdentityStateLabel(x)
		fmt.Fprintf(&b, "## %s %s（%s，角色=%s 租户=%s 凭据=%s）\n",
			x.ID, x.Name, lab, orDash(x.Role), orDash(x.Tenant), orDash(x.CredentialRef))
		rows := byIdentity[x.ID]
		if len(rows) == 0 {
			b.WriteString("- （无身份维覆盖单元——灰盒差分未按该身份登记）\n\n")
			continue
		}
		for _, c := range rows {
			fmt.Fprintf(&b, "- %s × %s → %s（观测=%s；%s）\n",
				strings.TrimSpace(c.Endpoint), c.VulnClass, c.Status, orDash(c.ObservedResult), truncateText(c.Notes, 80))
		}
		b.WriteString("\n")
	}
	if gen, ok := byIdentity["generic"]; ok {
		fmt.Fprintf(&b, "## 通用单元（未按身份区分）× %d\n", len(gen))
		for _, c := range gen {
			fmt.Fprintf(&b, "- %s × %s → %s\n", strings.TrimSpace(c.Endpoint), c.VulnClass, c.Status)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// writeIdentityMatrixDraft s4/s5/s6 收口时幂等投影身份矩阵交付物。
func (o *Orchestrator) writeIdentityMatrixDraft(p *store.Project, stageID string) {
	draft := o.identityMatrixDraft(p)
	if strings.TrimSpace(draft) == "" {
		return
	}
	if _, err := o.exec.WriteFile(p.ID, "deliverables/identity-matrix.engine.md", draft); err == nil {
		o.log(p, stageID, "🪪 身份矩阵引擎投影已更新（deliverables/identity-matrix.engine.md，台账同源禁手写）")
	}
}

// identityMatrixGapIssues 灰盒身份矩阵缺口门：≥2 个有效认证类身份而覆盖矩阵零身份维 → 拦截。
// 匿名/单身份项目不受影响；guard enforce_identity_matrix。
func (o *Orchestrator) identityMatrixGapIssues(p *store.Project) []string {
	ids, err := o.store.ListIdentities(p.ID)
	if err != nil {
		return nil
	}
	validAuthed := 0
	for _, x := range ids {
		lab := IdentityStateLabel(x)
		if (x.Kind == "authenticated" || x.Kind == "low_privilege" || x.Kind == "high_privilege" || x.Kind == "service") &&
			(lab == "AUTHENTICATED" || lab == "LOW_PRIVILEGE" || lab == "HIGH_PRIVILEGE" || lab == "SERVICE_IDENTITY") {
			validAuthed++
		}
	}
	if validAuthed < 2 {
		return nil // 单身份/纯匿名项目不构成矩阵口径
	}
	covAll, _ := o.store.ListCoverage(p.ID)
	for _, c := range covAll {
		if strings.TrimSpace(c.IdentityRef) != "" {
			return nil // 已有身份维单元 → 矩阵在登记
		}
	}
	// v8.9.1（核对修复）：N/A 豁免兑现——门文案承诺「交付物声明 N/A 与原因」，
	// 此前声明了仍拦（承诺无引擎侧兑现）。s6 交付物含「身份矩阵」+「N/A/不适用」即豁免。
	if o.identityMatrixNAExempt(p) {
		return nil
	}
	return []string{fmt.Sprintf("灰盒身份矩阵缺失（v8.9.0 §6.2）：项目有 %d 个有效认证类身份，覆盖矩阵零身份维单元——" +
		"身份差分（匿名 vs 登录、普通 vs 高权限、同角色异用户、同用户异租户）必须以 update_coverage identity_ref 逐身份登记观测；" +
		"确不适用（无授权差异面）时在 s6 交付物声明 N/A 与原因。身份台账：%s",
		validAuthed, identityNameList(ids))}
}

// identityNameList 身份名清单（缺口门文案用，截断）。
func identityNameList(ids []*store.IdentityRecord) string {
	names := make([]string, 0, len(ids))
	for _, x := range ids {
		names = append(names, x.Name+"("+IdentityStateLabel(x)+")")
	}
	sort.Strings(names)
	return truncateText(strings.Join(names, "、"), 200)
}

// orDash 空值显示占位。
func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// contextWithIdentityLedger 上下文包装：s4/s5/s6 注入身份台账块。
func (o *Orchestrator) identityLedgerForStage(stageID string) bool {
	return stageID == "s4" || stageID == "s5" || stageID == "s6"
}

// planDepCycleCheck v8.9.1：同批 depends_on 环依赖预检（方案 §8.2 任务依赖图必须无环）。
// 标题级边解析：depends_on 元素命中同批先前/任意项标题即成边；引用不存在项在此放行
// （建档阶段按幻影依赖拒绝）。检测到环返回拦截文案，否则空串。
func (o *Orchestrator) planDepCycleCheck(p *store.Project, stageID string, titles []any) string {
	type item struct {
		title string
		deps  []string
	}
	batch := make([]item, 0, len(titles))
	idx := map[string]int{} // 标题→批内下标
	for _, it := range titles {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		ti, _ := m["title"].(string)
		if strings.TrimSpace(ti) == "" {
			continue
		}
		idx[ti] = len(batch)
		deps := []string{}
		if rawDeps, ok := m["depends_on"].([]any); ok {
			for _, rd := range rawDeps {
				ds, _ := rd.(string)
				if strings.TrimSpace(ds) != "" {
					deps = append(deps, strings.TrimSpace(ds))
				}
			}
		}
		batch = append(batch, item{title: ti, deps: deps})
	}
	// 邻接表（仅同批边）+ DFS 判环
	adj := map[int][]int{}
	for i, it := range batch {
		for _, d := range it.deps {
			if j, ok := idx[d]; ok {
				adj[i] = append(adj[i], j)
			}
		}
	}
	const (white, grey, black = 0, 1, 2)
	color := make([]int, len(batch))
	var dfs func(i int) []string
	dfs = func(i int) []string {
		color[i] = grey
		for _, j := range adj[i] {
			if color[j] == grey {
				return []string{batch[i].title, batch[j].title}
			}
			if color[j] == white {
				if cyc := dfs(j); cyc != nil {
					return append([]string{batch[i].title}, cyc...)
				}
			}
		}
		color[i] = black
		return nil
	}
	for i := range batch {
		if color[i] == white {
			if cyc := dfs(i); cyc != nil {
				o.log(p, stageID, "⛔ 计划被拒：同批依赖成环（方案 §8.2 依赖图必须无环）")
				return "错误: 环依赖计划被拒绝——" + strings.Join(cyc, " → ") + "（方案 §8.2：任务依赖图必须无环，请拆解为线性前置链）"
			}
		}
	}
	return ""
}

// exportIdentitiesJSON v8.9.1：身份台账同步落盘 identities.json（幂等快照）——离线身份
// 矩阵门与结项导出的身份维事实源。修复前仅 update_coverage 路径导出：只登记身份未动覆盖
// 时 identities.json 缺失/滞后，离线门对真实项目失明。
func (o *Orchestrator) exportIdentitiesJSON(p *store.Project) {
	if idents, err := o.store.ListIdentities(p.ID); err == nil {
		if b, merr := json.Marshal(idents); merr == nil {
			_, _ = o.exec.WriteFile(p.ID, "identities.json", string(b))
		}
	}
}

// identityMatrixNAExempt s6 交付物声明身份矩阵 N/A 与原因 → 豁免（确定性标记：
// 文件含「身份矩阵」且含「N/A」或「不适用」；仅认 s6- 前缀交付物，防上游语料天然满足）。
func (o *Orchestrator) identityMatrixNAExempt(p *store.Project) bool {
	names, err := o.exec.ListDir(p.ID, "deliverables")
	if err != nil {
		return false
	}
	for _, rel := range names {
		base := filepath.Base(rel)
		if !strings.HasPrefix(base, "s6-") || !strings.HasSuffix(base, ".md") {
			continue
		}
		raw, rerr := o.exec.ReadFile(p.ID, rel)
		if rerr != nil {
			continue
		}
		if strings.Contains(raw, "身份矩阵") &&
			(strings.Contains(raw, "N/A") || strings.Contains(raw, "不适用")) {
			return true
		}
	}
	return false
}
