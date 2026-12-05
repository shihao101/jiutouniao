package engine

// v8.4.0 方案 v2 §4.1 L0 舰队基线门 + §4.3 三态退出（开放承诺禁令）。
//
// §4.1：低本高产出探针族（bundle/sourcemap、敏感路径簇、管理面、安全头、方法位）对全部
// tested 主机强制留痕——每台 1-2 请求、全站小时级完成，是「广度铺面必须标准化」的引擎门。
// 实证：全域任务对 oauth 单站做过 .map 探测却未全站铺开，同日聚焦任务在同一 host 的
// 15.5MB 生产 source map（含密钥材料）上发现高危——T0 真阴性掩盖了 L0 缺口。
//
// §4.3：三态退出纪律——「S5 可按需深化」类开放承诺不是终态；深化必须落复测卡/VT
//（deferred/conditional）或补测终态，开放式状态阻塞收口（实测「S5 可按需深化」批次承诺未兑现
// 且未入盲区章）。

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// l0Family L0 基线探针族（引擎单一事实源；族名与匹配关键词均为通用形态，不含项目专名）。
type l0Family struct {
	Name     string
	Keywords []string // 对覆盖条目文本（endpoint/param/vuln_class/notes 小写化）做包含匹配
}

var l0BaselineFamilies = []l0Family{
	{Name: "JS bundle 与 source map", Keywords: []string{"sourcemap", "source map", ".js.map", "js bundle", "bundle 探测"}},
	{Name: "敏感路径簇", Keywords: []string{".env", ".git", ".svn", "敏感路径", "备份文件", "敏感文件"}},
	{Name: "管理面与默认入口", Keywords: []string{"管理面", "phpmyadmin", "/admin", "console", "默认入口", "管理端口"}},
	{Name: "安全响应头与会话属性", Keywords: []string{"安全响应头", "csp", "hsts", "x-frame", "set-cookie", "响应头基线"}},
	{Name: "方法位与目录列举", Keywords: []string{"options", "propfind", "webdav", "目录列举", "目录枚举", "方法位"}},
}

// l0PromotedSeen v8.4.0（复核 M1）：L0 阳性升级提示幂等——时间线已有同标记即不再追加。
func (o *Orchestrator) l0PromotedSeen(p *store.Project, mark string) bool {
	tls, err := o.store.ListTimelineCached(p.ID)
	if err != nil {
		return false
	}
	for _, t := range tls {
		if strings.Contains(t.Event, mark) {
			return true
		}
	}
	return false
}

// l0FamilyCovered 主机在该探针族是否有覆盖留痕（hostMatched 归属 + 族关键词命中）。
func l0FamilyCovered(cov []*store.CoverageEntry, host string, fam l0Family) (covered, positive bool) {
	for i := range cov {
		c := cov[i]
		if !hostMatched(c, host) {
			continue
		}
		text := hostEntryCorpus(c)
		hit := false
		for _, kw := range fam.Keywords {
			if strings.Contains(text, kw) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		covered = true
		if c.Status == "vulnerable" {
			positive = true
		}
	}
	return covered, positive
}

// l0BaselineIssues v8.4.0（方案 v2 §4.1）：L0 舰队基线门——tested 主机 × 五探针族逐格对账，
// 缺留痕的主机×家族点名拦截（L0 未通过不允许标记 tested）；家族阳性主机留痕升级深化队列。
// 阈值口径与主机覆盖对账门一致（≥MinHostsForHostGate 生效，单/少主机项目由 coverageGate 兜底）。
func (o *Orchestrator) l0BaselineIssues(p *store.Project, stageID string) []string {
	if stageID != "s4" && stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceL0FleetBaseline }) {
		return nil
	}
	assets, err := o.store.ListAssets(p.ID)
	if err != nil || len(assets) == 0 {
		return nil
	}
	var hosts []string
	for _, a := range assets {
		if isHostAsset(a) && a.EffectiveScope() == "in_scope" {
			hosts = append(hosts, strings.ToLower(strings.TrimSpace(a.Value)))
		}
	}
	if len(hosts) < o.hostGateMinHosts() {
		return nil
	}
	cov, cerr := o.store.ListCoverage(p.ID)
	if cerr != nil || len(cov) == 0 {
		return nil
	}
	buckets := computeHostBuckets(cov, hosts, o.hostGateMinAttempts())
	var issues []string
	var testedHosts []string
	for h, b := range buckets {
		if b == bucketTested {
			testedHosts = append(testedHosts, h)
		}
	}
	sort.Strings(testedHosts)
	for _, h := range testedHosts {
		var missing []string
		for _, fam := range l0BaselineFamilies {
			covered, positive := l0FamilyCovered(cov, h, fam)
			if positive {
				// v8.4.0 §4.1：L0 阳性属实质状态迁移——时间线留痕（升级深化队列可审计），
				// 深化结论须落 coverage 终态或复测卡，禁止开放式承诺。
				// 复核 M1：deterministicGate 多路径重入——按 host×family 去重防审计噪音
				mark := fmt.Sprintf("L0 阳性（%s × %s）", h, fam.Name)
				if !o.l0PromotedSeen(p, mark) {
					_, _ = o.store.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: stageID,
						Event: "⬆ " + mark + "——纳入 L2/L3 深化队列：深化结论须落 coverage 终态或复测卡，禁止开放式承诺"})
				}
			}
			if !covered {
				missing = append(missing, fam.Name)
			}
		}
		if len(missing) > 0 {
			issues = append(issues, fmt.Sprintf(
				"L0 舰队基线门（v8.4.0 §4.1）：tested 主机 %s 缺 %d 个基线探针族留痕（%s）——每族 1-2 请求补探并 update_coverage 留痕（或 notes 注明「族豁免」+理由：静态站/无 JS/非 HTTP），L0 未通过的主机不得标记 tested",
				h, len(missing), strings.Join(missing, "、")))
		}
	}
	return issues
}

// openPromiseIssues v8.4.0（方案 v2 §4.3 三态退出）：覆盖台账中的开放式深化承诺
//（「按需深化/待深化/后续深化」）必须带复测卡/VT/deferred 归宿——开放式状态阻塞收口。
func (o *Orchestrator) openPromiseIssues(p *store.Project, stageID string) []string {
	if stageID != "s4" && stageID != "s6" && stageID != "s7" && stageID != "s8" {
		return nil
	}
	if !o.guardEnabled(func(g *config.GuardConfig) *bool { return g.EnforceTerminalDepthStates }) {
		return nil
	}
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil {
		return nil
	}
	phrases := []string{"按需深化", "待深化", "后续深化"}
	anchors := []string{"vt-", "复测卡", "deferred", "needs_follow_up", "复测卡 rc", "移交复测"}
	var issues []string
	for i := range cov {
		c := cov[i]
		notes := strings.ToLower(c.Notes)
		hit := ""
		for _, ph := range phrases {
			if strings.Contains(notes, ph) {
				hit = ph
				break
			}
		}
		if hit == "" {
			continue
		}
		anchored := false
		for _, an := range anchors {
			if strings.Contains(notes, an) {
				anchored = true
				break
			}
		}
		if anchored {
			continue
		}
		issues = append(issues, fmt.Sprintf(
			"三态退出（v8.4.0 §4.3）：覆盖单元 %s 的 notes 含开放式承诺「%s」且无复测卡/VT/deferred 归宿——深化须落复测卡四要素（启动条件/步骤/预期信号/轮次）或补测终态，禁止开放式状态收口",
			truncateText(c.Endpoint, 60), hit))
	}
	return issues
}

// ---- §4.2 主机类清单注册表（通用型：类别→最低测试集，全部只读探针族关键词） ----

// hostClassPlaybook v8.4.0（方案 v2 §4.2）：主机类别→最低测试集注册表（引擎单一事实源）。
// 每项=一组同义关键词（任一命中即该测试项覆盖，OR 语义）——标注类别的主机按此清单
// 对账类级留痕（与 L0 五族同族口径的类级扩展）；未标注类别的主机由 hostClassAdvisory 提醒。
var hostClassPlaybook = map[string][][]string{
	"SPA/前端应用":  {{"sourcemap", "source map", "js bundle"}, {"api"}, {"安全响应头"}},
	"CMS":           {{"管理面", "phpmyadmin", "manifests"}, {"版本", "指纹"}, {"敏感路径", "插件"}},
	"SSO/认证":      {{"api", "oauth"}, {"flow", "管理端点"}, {"redirect"}},
	"LMS/业务系统": {{"登录", "login"}, {"验证码", "captcha"}, {"错误页", "500"}, {"安全响应头"}},
	"DevOps/云原生": {{"匿名面", "403", "401"}, {"health", "version"}, {"6443", "管理端口"}},
	"静态站":         {{"目录列举", "目录枚举"}, {"敏感路径"}, {"安全响应头"}},
	"API 服务":      {{"api", "注入"}, {"匿名面", "401", "403"}, {"安全响应头"}},
	"邮件/DNS":      {{"spf", "dmarc", "rfc1918"}, {"中继", "relay", "smtp"}},
}

// hostClassGapNote v8.4.0（方案 v2 §4.2）：已标注类别的主机按类清单对账——缺口主机×缺族
// 清单提示级披露（上下文呈现，不新增拦截面：类级留痕由 L0 门与 27 类矩阵兜底硬约束）。
func (o *Orchestrator) hostClassGapNote(p *store.Project) string {
	assets, err := o.store.ListAssets(p.ID)
	if err != nil {
		return ""
	}
	cov, _ := o.store.ListCoverage(p.ID)
	if len(cov) == 0 {
		return ""
	}
	type gap struct{ host, class string; missing []string }
	var gaps []gap
	for _, a := range assets {
		v := strings.ToLower(strings.TrimSpace(a.Value))
		// 提醒口径放宽（与 hostClassAdvisory 同源）：hostRe TLD 表不含保留 TLD/新 gTLD，
		// 含点非 IP 即按主机形态对账
		hostLike := strings.Contains(v, ".") && net.ParseIP(v) == nil
		if (!isHostAsset(a) && !hostLike) || a.EffectiveScope() != "in_scope" || a.Metadata == nil {
			continue
		}
		class := strings.TrimSpace(a.Metadata["class"])
		fams, ok := hostClassPlaybook[class]
		if !ok {
			continue
		}
		h := v
		var missing []string
		for _, group := range fams {
			hit := false
			for _, kw := range group {
				for i := range cov {
					if hostMatched(cov[i], h) && strings.Contains(hostEntryCorpus(cov[i]), kw) {
						hit = true
						break
					}
				}
				if hit {
					break
				}
			}
			if !hit {
				missing = append(missing, group[0])
			}
		}
		if len(missing) > 0 {
			gaps = append(gaps, gap{h, class, missing})
		}
	}
	if len(gaps) == 0 {
		return ""
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].host < gaps[j].host })
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n### 类清单缺口（v8.4.0 §4.2：已标注类别主机按最低测试集对账——补探后 update_coverage 留痕）\n"))
	for _, g := range gaps {
		b.WriteString(fmt.Sprintf("- %s（%s）：缺 %s\n", g.host, g.class, strings.Join(g.missing, "、")))
	}
	return b.String()
}

// l2ClassStatsLine v8.4.0（方案 v2 §4.3 分层账，复核 H4）：已标注类别主机的类清单全项
// 留痕聚合——"L2 类清单：X/Y 已标注主机全项留痕"；无标注主机时不输出。
func (o *Orchestrator) l2ClassStatsLine(p *store.Project, cov []*store.CoverageEntry) string {
	assets, err := o.store.ListAssetsCached(p.ID)
	if err != nil {
		return ""
	}
	tagged, full := 0, 0
	var partial []string
	for _, a := range assets {
		v := strings.ToLower(strings.TrimSpace(a.Value))
		hostLike := strings.Contains(v, ".") && net.ParseIP(v) == nil
		if (!isHostAsset(a) && !hostLike) || a.EffectiveScope() != "in_scope" || a.Metadata == nil {
			continue
		}
		class := strings.TrimSpace(a.Metadata["class"])
		fams, ok := hostClassPlaybook[class]
		if !ok {
			continue
		}
		tagged++
		missing := 0
		for _, group := range fams {
			hit := false
			for _, kw := range group {
				for i := range cov {
					if hostMatched(cov[i], v) && strings.Contains(hostEntryCorpus(cov[i]), kw) {
						hit = true
						break
					}
				}
				if hit {
					break
				}
			}
			if !hit {
				missing++
			}
		}
		if missing == 0 {
			full++
		} else {
			partial = append(partial, fmt.Sprintf("%s 缺%d项", v, missing))
		}
	}
	if tagged == 0 {
		return ""
	}
	line := fmt.Sprintf("- L2 类清单：全项留痕 %d/%d 已标注主机", full, tagged)
	if len(partial) > 0 {
		line += "；缺口：" + truncateText(strings.Join(partial, "、"), 200)
	}
	return line + "\n"
}
