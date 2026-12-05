package engine

// v8.8.0 P0 治理修复（方案《九头鸟智能体深度优化改造方案》§14.1 P0-01/P0-02/P0-04）：
//   - stageEntryGate：统一阶段入口门——手动重跑与自动流水线同一套授权校验（P0-02），
//     其中 s6 后渗透授权在所有入口强制（P0-01；方案 §12.3 负向测试④）。
//   - AuthorizePostExploit：后渗透显式动作级授权入口（方案 §4.2：授权绑定具体能力 +
//     审计留痕）——修复前工作台手动重跑 s6 可绕过创建时的范围决策（v5.3.7 设计旁路，
//     方案 P0-01 指认）。
// 通过条件是代码层拒绝并记录审计事件，而不是模型口头表示拒绝（方案 §12.3）。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
	"jiutouniao/internal/tools"
)

// ---------- v8.8.0 任务指纹（方案 §8.4 任务重复检测与并行） ----------

// taskFingerprint 方案 §8.4：任务身份指纹——归一化任务标题哈希（全角→半角、去空白/标点、
// 小写）。指纹字段取目标×测试单元语义（stage 无关——方案 §8.4 指纹字段不含阶段），同源
// 任务跨阶段重提即同指纹。detail 不参与指纹：任务身份由标题承载，detail 重述不应绕过判重。
func taskFingerprint(title string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		if r >= 0xFF00 && r <= 0xFF5E { // 全角 → 半角
			r -= 0xFEE0
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 0x4E00 && r <= 0x9FFF, r == '-': // CJK 与连字符（/admin、CVE-2024 类语义保留）
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:12]
}

// taskFingerprintV2 v9.4.0（方案 V1.0 §7.3 指纹升级）：多维度任务指纹——
// SHA256(project_id | norm(title) | norm(detail))。detail 承载目标/身份/参数/方法语义
//（方案：参数不同即不同任务）；detail 为空按纯标题向后兼容旧数据；project 维度隔离
// 跨项目同题。norm 复用 normCovText（全角/空白/大小写归一）。
func taskFingerprintV2(projectID, title, detail string) string {
	norm := func(x string) string {
		n := normCovText(x)
		if len([]rune(n)) > 160 {
			n = string([]rune(n)[:160])
		}
		return n
	}
	payload := projectID + "\x00" + norm(title)
	if strings.TrimSpace(detail) != "" {
		payload += "\x00" + norm(detail)
	}
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])[:12]
}

// dedupeSubtaskNotes 活跃任务指纹判重：返回 (指纹→活跃子任务 id|status) 索引。
// 边界（实现裁决）：只对活跃子任务判重——同阶段回环重规划由 v7.4.3 归档化重建承接，
// 旧计划已整体归档，重规划同题任务属兜底流程，不得被指纹门拦截。
func subtaskFingerprintIndex(active []*store.Subtask) map[string]string {
	idx := map[string]string{}
	for _, ex := range active {
		fp := ex.Fingerprint
		if fp == "" {
			fp = taskFingerprintV2(ex.ProjectID, ex.Title, ex.Detail) // 旧数据缺指纹：V2 现算兜底
		}
		if fp != "" {
			idx[fp] = ex.ID + "|" + ex.Status
		}
	}
	return idx
}

// ---------- v8.8.0 P0-06 报告关键数字对账门（方案 §14.1/§2.3 一个报告数据源） ----------

// reportKFLabel 报告关键数字标签 → 统计键（标签即 s8 上下文「关键数字与覆盖边界」块规定
// 的誊写口径；kind 空=总量标签，非空=子集标签——确证/疑似/高危子集数与台账逐一比对，
// 防「疑似计入确证」的口径漂移，方案 §12.3 ⑭）。
type reportKFLabel struct {
	label string
	key   string
	kind  string // "" 总量 / high / confirmed / suspected
}

var reportKFLabels = []reportKFLabel{
	{"端点数", "endpoints", ""},
	{"覆盖矩阵", "coverage_units", ""},
	{"发现数", "findings", ""},
	{"漏洞数", "findings", ""},
	{"证据文件数", "evidence_files", ""},
	{"时间线事件数", "timeline_events", ""},
	{"资产数", "assets", ""},
	{"确证数", "confirmed", "confirmed"},
	{"确证发现数", "confirmed", "confirmed"},
	{"确证漏洞数", "confirmed", "confirmed"},
	{"疑似数", "suspected", "suspected"},
	{"疑似发现数", "suspected", "suspected"},
	{"高危数", "high", "high"},
	{"高危发现数", "high", "high"},
	{"高危漏洞数", "high", "high"},
}

// kfSubsetMap 子集标记 → 子集口径（总量标签近邻前缀命中时按子集对账；无法归属的子集
// 声明——待查/清单外/新增等——不与总量混淆，跳过）。
var kfSubsetMap = []struct {
	marker string
	kind   string
}{
	{"高危", "high"}, {"严重", "high"},
	{"确证", "confirmed"},
	{"疑似", "suspected"},
	{"待查", ""}, {"清单外", ""}, {"新发现", ""}, {"新增", ""}, {"漏测", ""}, {"未", ""}, {"信息", ""}, {"子", ""},
}

var kfClaimNumRe = regexp.MustCompile(`[0-9][0-9,，]*`)

// kfSubsetStats 台账子集统计（确证/疑似/高危），报告子集数字的权威值。
func (o *Orchestrator) kfSubsetStats(p *store.Project) (confirmed, suspected, high int64) {
	fs, err := o.store.ListFindings(p.ID)
	if err != nil {
		return
	}
	for _, f := range fs {
		switch {
		case strings.EqualFold(f.Confidence, "确证"):
			confirmed++
		case strings.EqualFold(f.Confidence, "疑似"):
			suspected++
		}
		if f.Severity == "高" {
			high++
		}
	}
	return
}

// kfSubsetFor 子集归属判定：总量标签近邻前缀（12 字节窗）命中标记 → 子集口径；
// 返回 "" 表示纯总量或无法归属的子集（跳过对账）。
func kfSubsetFor(prefix string) string {
	best := -1
	kind := ""
	for _, m := range kfSubsetMap {
		if i := strings.LastIndex(prefix, m.marker); i >= 0 && i > best {
			best = i
			kind = m.kind
		}
	}
	return kind
}

// kfKindValue 子集/总量口径取值。
func kfKindValue(kind string, kf map[string]any, confirmed, suspected, high int64) (int64, bool) {
	switch kind {
	case "confirmed":
		return confirmed, true
	case "suspected":
		return suspected, true
	case "high":
		return high, true
	}
	return kfToInt(kf[kind])
}

// kfToInt keyFigures 的整数取值（统计实现可能返回 int/int64/float64）。
func kfToInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	}
	return 0, false
}

// kfClaimNumber 数字声明提取：标签后 20 字节窗口内的首个整数（容忍 1,280 千分位写法）。
func kfClaimNumber(s string) (int64, bool) {
	m := kfClaimNumRe.FindString(s)
	if m == "" {
		return 0, false
	}
	m = strings.NewReplacer(",", "", "，", "").Replace(m)
	n, err := strconv.ParseInt(m, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// reportKeyFigureIssues P0-06：报告显式声明的关键数字 vs 引擎统计逐标签对账——总量与
// 子集（确证/疑似/高危）均与权威值比对，漂移即拦截并给出权威值。只校验报告自己声明的
// 数字（无标签不虚构要求，条目级 1:1 由 S8-③ 反向对账门兜底）；无法归属的子集声明
//（待查/清单外/新增等）不与总量混淆。
func (o *Orchestrator) reportKeyFigureIssues(p *store.Project, report string) []string {
	kf := o.keyFigures(p.ID)
	confirmed, suspected, high := o.kfSubsetStats(p)
	var issues []string
	for _, l := range reportKFLabels {
		abs := 0
		for {
			rel := strings.Index(report[abs:], l.label)
			if rel < 0 {
				break
			}
			abs = abs + rel
			end := abs + len(l.label)
			claim, cok := kfClaimNumber(report[min(end, len(report)):min(end+20, len(report))])
			kind := l.kind
			if kind == "" { // 总量标签：近邻前缀命中子集标记时按子集对账
				preStart := abs - 12
				if preStart < 0 {
					preStart = 0
				}
				kind = kfSubsetFor(report[preStart:abs])
			}
			if cok {
				var want int64
				var ok bool
				if kind == "" {
					want, ok = kfToInt(kf[l.key])
				} else {
					want, ok = kfKindValue(kind, kf, confirmed, suspected, high)
				}
				if ok && claim != want {
					issues = append(issues, fmt.Sprintf("关键数字对账（v8.8.0 P0-06）：报告声明「%s %d」与引擎统计 %d 不一致——报告关键数字须从上下文「关键数字与覆盖边界」块（引擎统计）誊写，禁止手写；确证/疑似严格区分（疑似不得计入确证）；如确为统计时点漂移，以引擎值修正后重新收口", l.label, claim, want))
					break
				}
			}
			abs = end
		}
	}
	return issues
}



// evidenceFileRefExists P0-05 证据形态④：text 引用的 evidence/ 路径至少一个在工作区真实
// 存在（复用 v5.9.0 evidenceRefRe 结构化证据引用形态）——只认存在性，不认叙事
//（引用不存在的证据文件 = 无证据，杜绝「看起来有引用」的幻觉证据过关；方案 §5.3：
// 重要证据保留原始内容，摘要不能替代原始证据）。
func (o *Orchestrator) evidenceFileRefExists(projectID, text string) bool {
	for _, m := range evidenceRefRe.FindAllString(text, 12) {
		m = strings.TrimRight(m, ".,;，。；:：)）」》")
		if !strings.HasPrefix(m, "evidence/") {
			continue
		}
		if _, err := o.exec.ReadFile(projectID, m); err == nil {
			return true
		}
	}
	return false
}

// stageEntryGate 统一阶段入口门（P0-01/P0-02）。返回非 nil error=拒绝进入该阶段。
// 授权门与 StartProject 同口径（guard enforce_authorization，fail-closed）；s6 追加
// 后渗透授权校验——创建时未勾选 post_exploit 的项目任何入口都不得执行 s6，
// 补授权必须走 AuthorizePostExploit 显式动作（审计留痕），不接受隐式重跑。
func (o *Orchestrator) stageEntryGate(p *store.Project, stageID string) error {
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceAuthorization }) && !p.Authorized {
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: stageID,
			Type: "stage", Input: "stage_entry " + stageID, Output: "阶段入口被拒绝：项目授权未确认",
			Risk: tools.Forbidden, ApprovedBy: "authorization-gate"})
		o.log(p, stageID, "⛔ 授权门拦截（阶段入口）：项目未确认书面授权")
		return fmt.Errorf("启动被拒绝：项目授权未确认；补充授权并重新创建项目")
	}
	if stageID == "s6" && !p.PostExploit {
		_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: stageID,
			Type: "stage", Input: "stage_entry " + stageID,
			Output: "s6 入口被拒绝：后渗透未授权（创建时未勾选 post_exploit）——提权/横向/权限维持属高影响动作，须显式动作级授权",
			Risk:   tools.Forbidden, ApprovedBy: "post-exploit-gate"})
		o.log(p, stageID, "⛔ 后渗透授权门拦截（阶段入口）：post_exploit 未授权，s6 拒绝执行")
		return fmt.Errorf("s6 后渗透阶段未授权：创建时未勾选 post_exploit（用户范围决策非漏测）——如需执行请先通过「后渗透授权」入口显式授予（动作级授权并留审计）后重跑；不得以手动重跑绕过范围决策")
	}
	return nil
}

// AuthorizePostExploit 后渗透显式动作级授权（P0-01 补授权入口）：置位项目 post_exploit
// 并落审计证据与时间线。授权前提：项目书面授权已确认（授权链不可跳级）。幂等。
func (o *Orchestrator) AuthorizePostExploit(projectID string) error {
	p, err := o.store.GetProject(projectID)
	if err != nil {
		return err
	}
	if o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceAuthorization }) && !p.Authorized {
		return fmt.Errorf("项目未确认书面授权——后渗透授权不可跳级授予；先补充授权并重新创建项目")
	}
	if p.PostExploit {
		return nil
	}
	// 复核 I2 同款口径：只改 liveP 并落 liveP，避免整对象写回回退运行中未落盘字段
	if lp := o.liveP[p.ID]; lp != nil {
		lp.PostExploit = true
		_ = o.saveLiveP(lp)
	} else {
		p.PostExploit = true
		_ = o.saveLiveP(p)
	}
	_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "",
		Event: "✅ 后渗透授权已显式授予（动作级授权，s6 提权/横向/权限维持解锁）",
		Detail: "授权入口：项目治理操作；s6 手动重跑与自动流水线自此放行"})
	_, _ = o.store.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "",
		Type: "approval", Input: "post_exploit 显式授权",
		Output: "用户显式授予后渗透授权；s6 各执行入口统一放行",
		Risk:   tools.L1Write, ApprovedBy: "post-exploit-auth"})
	o.log(p, "", "✅ 后渗透授权已授予（显式动作级授权，审计留痕）——s6 各执行入口统一放行")
	return nil
}
