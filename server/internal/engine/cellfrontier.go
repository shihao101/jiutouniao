package engine

// v8.5.0 R1/R2（P3-13/14）格子级前沿队列与跨目标复用显式化——
// docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §三 R1/R2。
// 调度语义（R1）：coverage+surface 的差集（open/blocked 格）即待派发队列；无格可派=该目标
// 收敛（不是模型自述完成）；公平份额=低于最低闭合率的目标优先取格。
// 复用语义（R2）：同栈复用每个目标仍各留一条 cell（notes 显式 reused_from:<目标>）；
// 复用只豁免 T0 探针类——EXT 深度类复用写侧拒绝（Tier-1/2 必须逐目标执行）。

import (
	"fmt"
	"sort"
	"strings"

	"jiutouniao/internal/store"
)

// CellTask 待派发格子任务。
type CellTask struct {
	Target  string `json:"target"`
	Endpoint string `json:"endpoint"`
	Param   string `json:"param"`
	Class   string `json:"class"`
	State   string `json:"state"` // open / blocked（blocked=换通道重探候选）
}

// BuildCellFrontier 格子前沿：open 与 blocked 格按公平份额排序（低于最低闭合率的
// 目标优先；同目标内 blocked 先于 open——重探义务优先于新开格）。
func BuildCellFrontier(cov []*store.CoverageEntry, targets []string, minShare float64) []CellTask {
	type cellKey struct{ target, endpoint, param, class string }
	cells := map[cellKey]string{}
	for _, c := range cov {
		st := cellStateOf(c)
		for _, t := range covEntryTargets(c, targets) {
			tk := covTargetKey(t)
			for _, cls := range cellClassesOf(c) {
				k := cellKey{tk, normCovText(c.Endpoint), normCovText(c.Param), normCovText(cls)}
				if old, ok := cells[k]; !ok || cellStateRank[st] > cellStateRank[old] {
					cells[k] = st
				}
			}
		}
	}
	closure := map[string][2]int{} // target → [closed, countable]
	for k, st := range cells {
		if st == cellOutOfScope {
			continue
		}
		c := closure[k.target]
		c[1]++
		if st == cellClosed {
			c[0]++
		}
		closure[k.target] = c
	}
	belowShare := map[string]bool{}
	for t, cc := range closure {
		if cc[1] > 0 && float64(cc[0])/float64(cc[1]) < minShare {
			belowShare[t] = true
		}
	}
	var out []CellTask
	for k, st := range cells {
		if st != cellOpen && st != cellBlocked {
			continue
		}
		out = append(out, CellTask{Target: k.target, Endpoint: k.endpoint, Param: k.param, Class: k.class, State: st})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ba, bb := belowShare[a.Target], belowShare[b.Target]
		if ba != bb {
			return ba // 低于公平份额的目标优先
		}
		sa, sb := cellStateRank[a.State], cellStateRank[b.State]
		if sa != sb {
			return sa > sb // blocked（重探义务）先于 open
		}
		return a.Target < b.Target
	})
	return out
}

// CellFrontierLine 前沿摘要行（update_coverage 回执与上下文包注入用）。
func CellFrontierLine(cov []*store.CoverageEntry, targets []string, minShare float64, top int) string {
	frontier := BuildCellFrontier(cov, targets, minShare)
	if len(frontier) == 0 {
		return "▦ 格子前沿：全部格子闭合（无 open/blocked 待派发）——收敛判据=队列空，非模型自述"
	}
	byTarget := map[string]int{}
	for _, t := range frontier {
		byTarget[t.Target]++
	}
	parts := []string{}
	for tg, n := range byTarget {
		parts = append(parts, fmt.Sprintf("%s×%d", tg, n))
	}
	sort.Strings(parts)
	var topCells []string
	for i, t := range frontier {
		if i >= top {
			break
		}
		ep := t.Endpoint
		if t.Param != "" {
			ep += "[" + t.Param + "]"
		}
		topCells = append(topCells, fmt.Sprintf("%s %s %s（%s）", t.Target, ep, t.Class, t.State))
	}
	return fmt.Sprintf("▦ 格子前沿：待派发 %d 格（%s）——优先：%s", len(frontier), strings.Join(parts, " "), strings.Join(topCells, "；"))
}

// reuseMarker 跨目标复用标记（R2：notes 显式 reused_from:<来源目标>）。
const reuseMarker = "reused_from:"

// validateCellReuse R2：复用只豁免 T0 探针类——EXT 深度类携带复用标记时写侧拒绝。
// 标记判定经 normCovText 归一化（全角冒号/全角字符/空白折叠不可绕过）。
// 返回错误消息（空串=通过）。
func validateCellReuse(classes []string, notes string) string {
	if !strings.Contains(normCovText(notes), reuseMarker) {
		return ""
	}
	tax := loadClassTaxonomy()
	for _, cls := range classes {
		for _, c := range tax.Classes {
			if c.Name == cls && c.Tier == "EXT" {
				return fmt.Sprintf("错误: 跨目标复用只豁免 T0 探针类——类 %q 属深度类，Tier-1/2 结论必须逐目标执行（同栈复用仅限 %s 标记的 T0 探针与 MCG 最小探针层）", cls, reuseMarker)
			}
		}
	}
	return ""
}

// primitiveChainCards v8.5.0 R5/P3-16：原语链确定性触发器（docs/优化方案 §三 R5）。
// 触发条件→引擎动作：READ+SQLI→数据导出影响证明卡；WRITE+AUTHZ→越权写入卡；
// CRED→凭据复用路径卡（进 S5 队列最前语义，由 impact_rank/queue 承接）；单点高危
// primitives <2 → 收口提示链缺口（不拦截，returnNote 提示）。卡去重按 class。
func (o *Orchestrator) primitiveChainCards(p *store.Project, stageID, findingID string, primitives []string) string {
	if len(primitives) == 0 {
		return ""
	}
	has := func(k string) bool {
		for _, pr := range primitives {
			if strings.EqualFold(pr, k) {
				return true
			}
		}
		return false
	}
	triggers := []struct {
		cond  bool
		class string
	}{
		// 终审 F8 附带发现：READ 不在六原语白名单（record_finding 确定性拒绝）——
		// 原 READ+SQLI 触发不可达（死代码）。改为 SQLI+任一其他原语（数据导出=SQLi 叠加任意能力）。
		{has("SQLI") && (has("WRITE") || has("EXEC") || has("CRED") || has("SSRF") || has("AUTHZ")), "数据导出影响证明"},
		{has("WRITE") && has("AUTHZ"), "越权写入"},
		{has("CRED"), "凭据复用路径"},
	}
	existing, _ := o.store.ListCards(p.ID)
	have := map[string]bool{}
	for _, c := range existing {
		have[c.Class] = true
	}
	// 终审 F8：present 取项目级并集（全部 findings 的 primitives 去重）+ 本条 finding——
	// 其他 finding 已确立的原语计入距离；重复标注自然去重（EXEC×5 不虚降距离）
	present := map[string]bool{}
	if fs, ferr := o.store.ListFindings(p.ID); ferr == nil {
		for _, f := range fs {
			for _, pr := range f.Primitives {
				present[strings.ToUpper(pr)] = true
			}
		}
	}
	for _, pr := range primitives {
		present[strings.ToUpper(pr)] = true
	}
	distance := 6 - len(present)
	if distance < 0 {
		distance = 0
	}
	chainStatus := ClassifyChainStatus(present)
	created := []string{}
	for _, tg := range triggers {
		if !tg.cond || have[tg.class] {
			continue
		}
		_ = o.store.UpsertCard(&store.CardRecord{
			ProjectID: p.ID, Stage: stageID, Class: tg.class, Target: findingID,
			State: "queued", Outcome: "primitive_chain",
			Distance: distance, ChainStatus: chainStatus,
		})
		created = append(created, tg.class)
	}
	if len(created) > 0 {
		return fmt.Sprintf("；[原语链触发] %s 卡已建（primitives=%s，距 RCE 原语数 %d，链状态 %s）", strings.Join(created, "、"), strings.Join(primitives, "+"), distance, chainStatus)
	}
	if len(primitives) == 1 {
		return fmt.Sprintf("；[原语链提示] 单点原语 %s——链缺口：按 capability-primitive-search 正向扩展/反向回推凑链", primitives[0])
	}
	return ""
}
