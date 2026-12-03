package engine

// v8.5.0 G1/P1-5/6 格子核算——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G1。
// 格子 = 目标 × 端点 × 参数 × 类（唯一键）。类来源三级：显式 classes（P0-4 强制携带）→
// taxonomy 桥接（T0/EXT 首个别名命中）→ vuln_class 原样兜底（保证任意条目都产生格子，不丢面）。
// 格子状态映射（条目级，同格多源取最强）：closed > out_of_scope > blocked > open。
// coverage_cells 为引擎官方统计函数之一——报告/自检唯一合法数字源（G3 数字禁手写延续）。

import (
	"fmt"
	"sort"
	"strings"

	"jiutouniao/internal/store"
)

// 格子状态枚举（coverage-contract v6.0 cell_state）。
const (
	cellClosed     = "closed"
	cellBlocked    = "blocked"
	cellOpen       = "open"
	cellOutOfScope = "out_of_scope"
)

var cellStateRank = map[string]int{cellOpen: 0, cellBlocked: 1, cellOutOfScope: 2, cellClosed: 3}

// cellClassesOf 条目的格子类集合（三级来源，见文件头）。
func cellClassesOf(c *store.CoverageEntry) []string {
	if len(c.Classes) > 0 {
		return c.Classes
	}
	tax := loadClassTaxonomy()
	vn := normCovText(c.VulnClass)
	for _, e := range tax.Classes {
		for _, a := range e.Aliases {
			an := normCovText(a)
			if an != "" && strings.Contains(vn, an) {
				return []string{e.Name}
			}
		}
	}
	if vn != "" {
		return []string{c.VulnClass}
	}
	return nil
}

// cellStateOf 条目 → 格子状态（契约映射：结论态=closed / 未定与拦截=blocked / 无效=out_of_scope / 其余=open）。
func cellStateOf(c *store.CoverageEntry) string {
	if c.Status == "skipped" {
		if entryInvalidTarget(c) {
			return cellOutOfScope
		}
		return cellOpen
	}
	switch c.Status {
	case "vulnerable", "no_issue_found", "ruled_out":
		return cellClosed
	case "waf_blocked", "needs_follow_up":
		return cellBlocked
	}
	return cellOpen
}

// computeCoverageCells 格子统计：全局计数、闭合率、分目标计数与最低闭合率。
// 闭合率 = closed / (total - out_of_scope)——免测格不进分母（可达即必测的对账口径）。
func computeCoverageCells(cov []*store.CoverageEntry, targets []string) map[string]any {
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
	byTarget := map[string]map[string]int{}
	total, closed, blocked, open, oos := 0, 0, 0, 0, 0
	for k, st := range cells {
		total++
		switch st {
		case cellClosed:
			closed++
		case cellBlocked:
			blocked++
		case cellOpen:
			open++
		case cellOutOfScope:
			oos++
		}
		bt := byTarget[k.target]
		if bt == nil {
			bt = map[string]int{}
			byTarget[k.target] = bt
		}
		bt["total"]++
		bt[st]++
	}
	rate := 0.0
	if denom := total - oos; denom > 0 {
		rate = float64(closed) / float64(denom)
	}
	minClosure := 0.0
	first := true
	for _, bt := range byTarget {
		denom := bt["total"] - bt[cellOutOfScope]
		if denom <= 0 {
			continue // 全 out_of_scope 的目标不计入最低闭合率（无可测分母）
		}
		r := float64(bt[cellClosed]) / float64(denom)
		if first || r < minClosure {
			minClosure = r
			first = false
		}
	}
	return map[string]any{
		"cell_total":         total,
		"cell_closed":        closed,
		"cell_blocked":       blocked,
		"cell_open":          open,
		"cell_out_of_scope":  oos,
		"cell_closure_rate":  rate,
		"by_target":          byTarget,
		"min_target_closure": minClosure,
	}
}

// ladderDepthName v8.5.0 R3（P3-15）：梯级中文名（S0 攻击阶梯 D0-D5）。
var ladderDepthName = map[int]string{
	0: "D0 指纹版本", 1: "D1 单发存在性", 2: "D2 差分对照", 3: "D3 OOB 回连确证",
	4: "D4 二阶存储路径", 5: "D5 原语凑链成立",
}

// ladderStatsBlock 到达梯级统计块（attack-graph 引擎草稿注入；数字引擎生成禁手写）。
// 按目标取 coverage 条目 Depth 的最大梯级，输出梯级分布与逐目标最高梯级。
// 终审 M-12 注释更正：当前实现只聚合 coverage.Depth 声明值，不聚合 finding primitives
//（spec R3 的 primitives 聚合为后续增强——D5 仅在模型显式声明 depth=D5 时出现）。
func (o *Orchestrator) ladderStatsBlock(p *store.Project) string {
	cov, err := o.store.ListCoverage(p.ID)
	if err != nil || len(cov) == 0 {
		return ""
	}
	targets := splitProjectTargets(p)
	maxDepth := map[string]int{}
	dist := map[int]int{}
	for _, c := range cov {
		d := depthNum(c.Depth)
		if d < 0 {
			continue
		}
		dist[d]++
		for _, t := range covEntryTargets(c, targets) {
			tk := covTargetKey(t)
			if d > maxDepth[tk] {
				maxDepth[tk] = d
			}
		}
	}
	if len(dist) == 0 {
		return ""
	}
	var bld strings.Builder
	bld.WriteString("## 到达梯级统计（v8.5.0 R3 引擎口径——数字禁手写）\n\n")
	order := []int{0, 1, 2, 3, 4, 5}
	distParts := []string{}
	for _, d := range order {
		if n := dist[d]; n > 0 {
			distParts = append(distParts, fmt.Sprintf("%s ×%d", ladderDepthName[d], n))
		}
	}
	bld.WriteString("- 条目梯级分布：" + strings.Join(distParts, "、") + "\n")
	if len(maxDepth) > 0 {
		tks := make([]string, 0, len(maxDepth))
		for tk := range maxDepth {
			tks = append(tks, tk)
		}
		sort.Strings(tks)
		perTarget := []string{}
		for _, tk := range tks {
			perTarget = append(perTarget, fmt.Sprintf("%s→%s", tk, ladderDepthName[maxDepth[tk]]))
		}
		bld.WriteString("- 逐目标最高梯级：" + strings.Join(perTarget, "；") + "\n")
	}
	// v8.6.0 S4/P2-15：梯级卡点分析——depth<2 的待续条目=缺差分对照（补 D2 解锁），
	// 盲态类待续=缺 OOB 回连（补 D3 解锁）；把「停在哪个梯级、缺什么」显式化
	stallDiff, stallOOB := 0, 0
	for _, c := range cov {
		if c.Status != "needs_follow_up" {
			continue
		}
		d := depthNum(c.Depth)
		if d >= 0 && d < 2 {
			stallDiff++
		}
		if IsBlindVulnClass(c.VulnClass) {
			stallOOB++
		}
	}
	if stallDiff > 0 || stallOOB > 0 {
		bld.WriteString(fmt.Sprintf("- 梯级卡点：缺差分对照（depth<2 待续）×%d；缺 OOB 回连（盲态待续）×%d——补对应证据后梯级解锁\n", stallDiff, stallOOB))
	}
	return bld.String()
}
