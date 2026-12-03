package engine

// v7.9.0 门测试——docs/优化方案_多目标全覆盖与反幻觉能力总案 §一/§二/§三/§四。
// 覆盖：G1 category/targets 写侧增强、G2 目标级覆盖门（缺口矩阵/blocker/单目标豁免）、
// G4 子任务产物门、S4 通道升级卡、R1 primitives 白名单、H5 标识符白门。

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v79MultiTargetProject 某 21 目标多银行项目形态：三目标多目标项目。
func v79MultiTargetProject(t *testing.T, o *Orchestrator) *store.Project {
	t.Helper()
	p := &store.Project{ID: "P-V79-MT", Name: "v79 多目标覆盖门", Authorized: true,
		Target:            "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com",
		ROEAcknowledgedAt: "2026-11-28T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestV79CategoryAutoDerivation G1：category 引擎归类 + targets 显式归属落库。
func TestV79CategoryAutoDerivation(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	args := map[string]any{"endpoint": "https://a.example.com/subs", "vuln_class": "资产测绘（活跃子域主动测绘）",
		"status": "needs_follow_up", "notes": "通道 TLS EOF", "observed_result": "channel_blocked",
		"targets": []any{"a.example.com", "b.example.com"}}
	r := o.dispatch(context.Background(), p, "s1", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "覆盖矩阵已更新") {
		t.Fatalf("update_coverage 应成功: %s", r)
	}
	cov, _ := o.store.ListCoverage(p.ID)
	if len(cov) != 1 || cov[0].Category != "asset" {
		t.Fatalf("category 应为 asset: %+v", cov)
	}
	if len(cov[0].Targets) != 2 || cov[0].Targets[0] != "a.example.com" {
		t.Fatalf("targets 显式归属应落库: %+v", cov[0].Targets)
	}
	// vuln_class 缺省 targets 兜底：endpoint 主机提取
	args2 := map[string]any{"endpoint": "https://c.example.com/wp-json/wp/v2/users", "vuln_class": "XSS（反射）", "classes": []any{"反射XSS探针"},
		"status": "needs_follow_up", "notes": "探针待投"}
	r = o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r, "覆盖矩阵已更新") {
		t.Fatalf("update_coverage#2 应成功: %s", r)
	}
	cov, _ = o.store.ListCoverage(p.ID)
	for _, c := range cov {
		if c.VulnClass == "XSS（反射）" && (len(c.Targets) != 1 || c.Targets[0] != "c.example.com") {
			t.Fatalf("targets 缺省应按 endpoint 提取: %+v", c.Targets)
		}
	}
}

// TestV79ChannelBlockedSemantics G1/S4：channel_blocked 语义校验 + 通道升级卡。
func TestV79ChannelBlockedSemantics(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	// 阳性终态 + channel_blocked → 拒绝
	args := map[string]any{"endpoint": "https://a.example.com/", "vuln_class": "未授权访问", "status": "no_issue_found", "classes": []any{"未授权/CMS管理面"},
		"notes": "基线", "observed_result": "channel_blocked"}
	if r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args)}); !strings.Contains(r, "channel_blocked") {
		t.Fatalf("channel_blocked+阴性终态应拒绝: %s", r)
	}
	// needs_follow_up + channel_blocked → 放行 + 升级卡
	args2 := map[string]any{"endpoint": "https://b.example.com/", "vuln_class": "未授权访问", "status": "needs_follow_up", "classes": []any{"未授权/CMS管理面"},
		"notes": "3 次 000 TLS EOF", "observed_result": "channel_blocked"}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "update_coverage", Arguments: mustJSON(t, args2)})
	if !strings.Contains(r, "覆盖矩阵已更新") || !strings.Contains(r, "通道升级卡") {
		t.Fatalf("channel_blocked 应放行并建升级卡: %s", r)
	}
	tl, _ := o.store.ListTimeline(p.ID)
	found := false
	for _, ev := range tl {
		if strings.Contains(ev.Event, "通道升级卡") {
			found = true
		}
	}
	if !found {
		t.Fatalf("通道升级卡应落时间线")
	}
}

// TestV79CoverageGateGapsAndBlockers G2：缺口矩阵 + invalid_target 豁免 + 单目标不生效。
func TestV79CoverageGateGapsAndBlockers(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	// A：两个类有单元；B：整目标 skipped+invalid（豁免）；C：零命中（由逐目标对账门管）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/search?q=jt28x", Param: "q", VulnClass: "XSS（反射）",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "基线对照命中"})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/index.php/fxrate", Param: "date", VulnClass: "注入（SQLi 参数面）",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "单变量差分"})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s1",
		Endpoint: "b.example.com（shadow）", VulnClass: "资产测绘（DNS/WHOIS/CT 被动）",
		Status: "skipped", Notes: "WHOIS：No match for domain（未注册）→ invalid_target，不访问"})
	issues := o.coverageGateIssues(p, "s4")
	joined := strings.Join(issues, "\n")
	// C 零命中目标由既有 targetCoverageRecon 门拦截（零覆盖=归宿缺失），本门只管「已触达但类缺口」
	if strings.Contains(joined, "c.example.com") {
		t.Fatalf("零命中目标应由逐目标对账门管辖，本门不重复点名: %s", joined)
	}
	if strings.Contains(joined, "b.example.com") {
		t.Fatalf("invalid_target 目标应豁免: %s", joined)
	}
	if !strings.Contains(joined, "a.example.com × CORS") || !strings.Contains(joined, "a.example.com × CSRF") {
		t.Fatalf("A 目标缺失类应点名（A 只覆盖 2 类）: %s", joined)
	}
	// 仅资产测绘单元的目标（recon 通过但漏洞类零触达）——本门核心命中形态（某项目 micb/mmftb 位型）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s2",
		Endpoint: "c.example.com 子域候选", VulnClass: "资产测绘（主动子域主动测绘）",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "CT 被动"})
	issues = o.coverageGateIssues(p, "s4")
	joined = strings.Join(issues, "\n")
	if !strings.Contains(joined, "c.example.com × 注入探针") {
		t.Fatalf("仅测绘触达的目标应被点名类缺口: %s", joined)
	}
	// 单目标项目不生效
	p1 := &store.Project{ID: "P-V79-S1", Name: "单目标", Authorized: true, Target: "https://a.example.com",
		ROEAcknowledgedAt: "2026-11-28T00:00:00Z"}
	_ = o.store.SaveProject(p1)
	if iss := o.coverageGateIssues(p1, "s4"); len(iss) != 0 {
		t.Fatalf("单目标项目覆盖门应不生效: %v", iss)
	}
}

// TestV79SubtaskArtifactGate G4：finished 声明产物缺失拒绝；产物在位放行。
func TestV79SubtaskArtifactGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	st := &store.Subtask{ID: "ST-V79-1", ProjectID: p.ID, Stage: "s2", Title: "S2-9 自述面清单", Status: "running"}
	if err := o.store.SaveSubtask(st); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"id": "ST-V79-1", "status": "finished", "result": "清单已产出",
		"artifacts": []any{"checklist.json"}}
	if r := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "update_subtask", Arguments: mustJSON(t, args)}); !strings.Contains(r, "产物一致性门") {
		t.Fatalf("产物缺失的 finished 应拦截: %s", r)
	}
	if _, werr := o.exec.WriteFile(p.ID, "checklist.json", `{"items":[{"id":"CL-1","item":"robots.txt","class":"自述面"}]}`); werr != nil {
		t.Fatal(werr)
	}
	r := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "update_subtask", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "已更新子任务") {
		t.Fatalf("产物在位的 finished 应放行: %s", r)
	}
}

// TestV79PrimitivesWhitelist R1：primitives 白名单拒绝非法值；合法值落库。
func TestV79PrimitivesWhitelist(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	bad := map[string]any{"title": "测试发现", "severity": "低", "detail": "d", "confidence": "疑似", "primitives": "EXEC, RCE0DAY"}
	if r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "record_finding", Arguments: mustJSON(t, bad)}); !strings.Contains(r, "primitives 仅允许") {
		t.Fatalf("非法原语应拒绝: %s", r)
	}
	okArgs := map[string]any{"title": "测试发现2", "severity": "低", "detail": "d", "confidence": "疑似", "primitives": "exec/write"}
	r := o.dispatch(context.Background(), p, "s4", llm.ToolCall{Name: "record_finding", Arguments: mustJSON(t, okArgs)})
	if !strings.Contains(r, "已登记") {
		t.Fatalf("合法原语应放行: %s", r)
	}
	fs, _ := o.store.ListFindings(p.ID)
	ok := false
	for _, f := range fs {
		if f.Title == "测试发现2" && len(f.Primitives) == 2 && f.Primitives[0] == "EXEC" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("primitives 归一化大写应落库")
	}
}

// TestV79IdentifierWhitelist H5：基域已授权但主机未登记（typo）→ 拦截；域外第三方不误伤。
func TestV79IdentifierWhitelist(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	report := "# 报告\n目标覆盖见 https://a.example.com 与 https://firfox.example.com（typo 样本）。\n工具来源 github.com 不属授权面。"
	if _, werr := o.exec.WriteFile(p.ID, "report.md", report); werr != nil {
		t.Fatal(werr)
	}
	issues := o.identifierWhitelistIssues(p)
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "firfox.example.com") {
		t.Fatalf("基域内 typo 主机应被点名: %s", joined)
	}
	if strings.Contains(joined, "github.com") || strings.Contains(joined, "a.example.com") {
		t.Fatalf("域外第三方与已登记主机不应误伤: %s", joined)
	}
	// 补登记资产后放行
	_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
		Value: "firfox.example.com", ScopeStatus: "in_scope", ScopeEvidence: "授权清单补录"})
	if iss := o.identifierWhitelistIssues(p); len(iss) != 0 {
		t.Fatalf("补登记后应放行: %v", iss)
	}
}

// TestV79AssetFingerprintHook S5/R4：版本指纹→CVE 任务卡；无 checklist 目标→五轨任务卡。
func TestV79AssetFingerprintHook(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	args := map[string]any{"type": "Web应用", "value": "jsecure.example.com", "scope_status": "in_scope",
		"scope_evidence": "授权清单#1", "detail": "Apache Tomcat/9.0.71 前置 Apache/2.4.37"}
	r := o.dispatch(context.Background(), p, "s2", llm.ToolCall{Name: "record_asset", Arguments: mustJSON(t, args)})
	if !strings.Contains(r, "CVE 对照任务卡") {
		t.Fatalf("版本指纹应触发 CVE 任务卡: %s", r)
	}
	if !strings.Contains(r, "五轨深挖任务卡") {
		t.Fatalf("无 checklist.json 应触发五轨任务卡: %s", r)
	}
	tl, _ := o.store.ListTimeline(p.ID)
	cve, five := false, false
	for _, ev := range tl {
		if strings.Contains(ev.Event, "CVE 对照任务卡") {
			cve = true
		}
		if strings.Contains(ev.Event, "五轨深挖任务卡") {
			five = true
		}
	}
	if !cve || !five {
		t.Fatalf("任务卡应落时间线 cve=%v five=%v", cve, five)
	}
}

// TestV79StandardAbsorbsScan v8.0.0（用户决策②）：扫描档并入标准档——SQL 写语义框架在
// production_safe 同源拦截；ValidProfiles 收敛为两服务形态（standard/redteam）。
func TestV79StandardAbsorbsScan(t *testing.T) {
	if hits := profileViolations(ProfileProductionSafe, "sqlmap -u http://x.example.com/a=1 --dump", false); len(hits) == 0 {
		t.Fatalf("标准档应拦截写语义框架（工具面并入后红线不变）")
	}
	if hits := profileViolations(ProfileProductionSafe, "ffuf -u http://x.example.com/FUZZ -w d.txt -rate 1", true); len(hits) != 0 {
		t.Fatalf("只读扫描命令不应被拦: %v", hits)
	}
	vp := ValidProfiles()
	if len(vp) != 2 || vp[0] != "production_safe" || vp[1] != "redteam" {
		t.Fatalf("ValidProfiles 应为两服务形态: %v", vp)
	}
	// 红队档放行验证（§二 决策表）：webshell 植入/上传可执行/受控导出不再档内拦截（走审批）
	if hits := profileViolations(ProfileRedTeam, "echo '<?php @eval($_POST[1]);?>' > /var/www/shell.php", false); len(hits) != 0 {
		t.Fatalf("红队档 webshell 植入应放行走审批: %v", hits)
	}
	if hits := profileViolations(ProfileRedTeam, "curl -T exp.sh http://x.example.com/", false); len(hits) != 0 {
		t.Fatalf("红队档上传可执行应放行走审批: %v", hits)
	}
	// 红队档维持禁止（§二 定案）
	for _, cmd := range []string{"hping3 -S target.example.com --flood", "brutespray --file creds.txt",
		"mkfs.ext4 /dev/sdb1", "mysql -e 'DELETE FROM users'", "DROP TABLE users;"} {
		if hits := profileViolations(ProfileRedTeam, cmd, false); len(hits) == 0 {
			t.Fatalf("红队档应拦截维持禁止项: %s", cmd)
		}
	}
}

// TestV79S8EngineDrafts R1/R2/R3：s8 收口生成 attack-graph.engine.md 与解锁项工单。
func TestV79S8EngineDrafts(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	_, _ = o.store.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s5", Title: "后台账号 display_name 全量枚举",
		Severity: "中", Detail: "18 条 user--user 暴露 display_name", Confidence: "确证", ImpactRank: 6,
		Primitives: []string{"AUTHZ"}})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/wp-content/debug.log", VulnClass: "信息泄露（调试日志公开可读）",
		Status: "needs_follow_up", Notes: "通道 TLS EOF", ObservedResult: "channel_blocked"})
	_, _ = o.store.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s1", Type: "域名",
		Value: "shadow.example.org", ScopeStatus: "shadow_pending"})
	o.s8EngineDrafts(p)
	g1, err1 := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if err1 != nil || !strings.Contains(g1, "AUTHZ") || !strings.Contains(g1, "解锁边=身份") {
		t.Fatalf("attack-graph.engine.md 应含原语与解锁边: %v", err1)
	}
	g2, err2 := o.exec.ReadFile(p.ID, "deliverables/s8-解锁项与扩权工单.md")
	if err2 != nil || !strings.Contains(g2, "身份解锁") || !strings.Contains(g2, "shadow.example.org") || !strings.Contains(g2, "通道恢复") {
		t.Fatalf("解锁项工单应含三节: %s", g2)
	}
}

// TestV79CoverageStats G1：引擎官方统计函数（stats_contract 单一事实源）+ s8 草稿统计块。
func TestV79CoverageStats(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/", VulnClass: "XSS（反射）", Status: "vulnerable", Notes: "命中"})
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s1",
		Endpoint: "a.example.com 子域", VulnClass: "资产测绘（DNS/WHOIS/CT 被动）", Status: "no_issue_found",
		ObservedResult: "negative_valid", Notes: "CT"})
	stats := o.coverageStats(p)
	if stats == nil {
		t.Fatal("coverageStats 不应返回 nil")
	}
	if got := stats["entries"].(int); got != 2 {
		t.Fatalf("entries 应为 2: %v", got)
	}
	cat := stats["by_category"].(map[string]int)
	if cat["vuln"] != 1 || cat["asset"] != 1 {
		t.Fatalf("category 归类应 vuln=1/asset=1: %v", cat)
	}
	bt := stats["by_target"].(map[string]int)
	if bt["a.example.com"] != 2 {
		t.Fatalf("分目标归因应 a=2: %v", bt)
	}
	// s8 草稿应内嵌统计块
	_, _ = o.store.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s5", Title: "枚举面", Severity: "低",
		Detail: "d", Confidence: "疑似"})
	o.s8EngineDrafts(p)
	g, rerr := o.exec.ReadFile(p.ID, "deliverables/attack-graph.engine.md")
	if rerr != nil || !strings.Contains(g, "coverageStats 引擎口径") || !strings.Contains(g, `"vuln": 1`) {
		t.Fatalf("s8 草稿应内嵌 coverageStats 统计块: %s", g[:400])
	}
}

// TestV79DeterministicGateS4FiresCoverageGate 集成：真实 deterministicGate s4 路径触发覆盖门。
func TestV79DeterministicGateS4FiresCoverageGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/search?q=x", Param: "q", VulnClass: "XSS（反射）",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "基线"})
	issues := o.deterministicGate(p, "s4")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "v7.9.0 目标级覆盖门（G2）") {
		t.Fatalf("deterministicGate(s4) 应触发 v7.9.0 覆盖门: %s", joined)
	}
}

// TestV79DeterministicGateS8FiresIdentifierGate 集成：真实 deterministicGate s8 路径触发标识符白门。
func TestV79DeterministicGateS8FiresIdentifierGate(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := v79MultiTargetProject(t, o)
	report := "# 报告\n目标 https://a.example.com 全部收口。另见 https://firfox.example.com。\n"
	if _, werr := o.exec.WriteFile(p.ID, "report.md", report); werr != nil {
		t.Fatal(werr)
	}
	issues := o.deterministicGate(p, "s8")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "v7.9.0 标识符白门（H5）") {
		t.Fatalf("deterministicGate(s8) 应触发标识符白门: %s", joined)
	}
}

// TestV79StatsParityRealProject G1 跨实现同源对照：computeCoverageStats（Go）与
// tools-extra/gen-selfcheck.py --generate（离线）在同一真实台账上的数字必须一致。
// 期望值取自审计定案的机械口径（已由 --generate 与审计脚本双向确证）。
// 数据源经环境变量 JT28_COVERAGE_JSON 显式注入（仓库文件禁止内嵌真实项目 ID——
// pack.py 敏感扫描红线）；未设置时 skip（CI/无本地数据环境）。
func TestV79StatsParityRealProject(t *testing.T) {
	path := os.Getenv("JT28_COVERAGE_JSON")
	if path == "" {
		t.Skip("未设置 JT28_COVERAGE_JSON（真实台账经环境变量显式注入），跳过同源对照")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skip("真实项目 coverage.json 不存在（非本机环境），跳过同源对照")
	}
	var cov []*store.CoverageEntry
	if err := json.Unmarshal(raw, &cov); err != nil {
		t.Fatalf("coverage.json 解析失败: %v", err)
	}
	// 目标行（s1-范围边界表 21 根域，与台账同源）
	targets := []string{"cbm.gov.mm", "meb.gov.mm", "mmftb.gov.mm", "micb.gov.mm", "madb.gov.mm",
		"kbzbank.com", "cbbank.com.mm", "ayabank.com", "mabbank.com", "mcb.com.mm", "fpb.com.mm",
		"yomabank.com", "agdbank.com", "uab.com.mm", "ablmm.com", "gtbmm.com", "mtb.com.mm",
		"abank.com.mm", "mobmyanmar.com", "tuncommercialbank.com", "tunfoundationbankmyanmar.com"}
	stats := computeCoverageStats(cov, targets)
	if stats["entries"].(int) != 140 {
		t.Fatalf("entries 应为 140: %v", stats["entries"])
	}
	if stats["count_sum"].(int) != 142 {
		t.Fatalf("count_sum 应为 142: %v", stats["count_sum"])
	}
	st := stats["by_status"].(map[string]int)
	want := map[string]int{"needs_follow_up": 85, "no_issue_found": 29, "vulnerable": 12, "waf_blocked": 5, "skipped": 5, "ruled_out": 4}
	for k, v := range want {
		if st[k] != v {
			t.Fatalf("by_status[%s] 应为 %d: %v", k, v, st)
		}
	}
	cat := stats["by_category"].(map[string]int)
	wantCat := map[string]int{"vuln": 60, "asset": 55, "foothold": 21, "persist": 3, "T": 1}
	for k, v := range wantCat {
		if cat[k] != v {
			t.Fatalf("by_category[%s] 应为 %d: %v", k, v, cat)
		}
	}
	if stats["vuln_persist"].(int) != 63 {
		t.Fatalf("vuln_persist 应为 63: %v", stats["vuln_persist"])
	}
	nfu := stats["nfu_by_category"].(map[string]int)
	wantNfu := map[string]int{"vuln": 14, "asset": 50, "foothold": 20, "persist": 1}
	for k, v := range wantNfu {
		if nfu[k] != v {
			t.Fatalf("nfu_by_category[%s] 应为 %d: %v", k, v, nfu)
		}
	}
	btv := stats["by_target_vuln"].(map[string]int)
	if btv["mcb.com.mm"] != 23 || btv["micb.gov.mm"] != 2 || btv["kbzbank.com"] != 2 {
		t.Fatalf("漏洞类分目标对照失败（mcb 23/micb 2/kbzbank 2）: %v", btv)
	}
}

// TestV79GateReplayRealProject 第五/六轮：真实台账上门回放——若 v7.9.0 门当时存在，
// 必须拦住历史项目的目标级缺口（micb/mmftb/kbzbank 位型）。env 注入，缺省 skip。
func TestV79GateReplayRealProject(t *testing.T) {
	path := os.Getenv("JT28_COVERAGE_JSON")
	if path == "" {
		t.Skip("未设置 JT28_COVERAGE_JSON，跳过真实台账回放")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skip("真实台账不可读，跳过")
	}
	var cov []*store.CoverageEntry
	if err := json.Unmarshal(raw, &cov); err != nil {
		t.Fatalf("coverage.json 解析失败: %v", err)
	}
	o, _ := v48Orchestrator(t)
	// 回放项目必须携带真实目标的 21 行目标（与台账主机族一致——否则归因零命中早退）
	targets := []string{"cbm.gov.mm", "meb.gov.mm", "mmftb.gov.mm", "micb.gov.mm", "madb.gov.mm",
		"kbzbank.com", "cbbank.com.mm", "ayabank.com", "mabbank.com", "mcb.com.mm", "fpb.com.mm",
		"yomabank.com", "agdbank.com", "uab.com.mm", "ablmm.com", "gtbmm.com", "mtb.com.mm",
		"abank.com.mm", "mobmyanmar.com", "tuncommercialbank.com", "tunfoundationbankmyanmar.com"}
	p := &store.Project{ID: "P-V79-REPLAY", Name: "真实台账回放", Authorized: true,
		Target: strings.Join(targets, "\n"), ROEAcknowledgedAt: "2026-11-28T00:00:00Z"}
	if err := o.store.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	for _, c := range cov {
		cc := *c
		cc.ProjectID = p.ID
		if err := o.store.AddCoverageKeepKey(&cc); err != nil {
			t.Fatalf("导入条目失败: %v", err)
		}
	}
	issues := o.coverageGateIssues(p, "s4")
	joined := strings.Join(issues, "\n")
	// 回放钉值：历史缺口机械复算=113（审计口径——注入 1 站/XSS 1 参/四类零覆盖/6 目标 ≤2 单元）
	if !strings.Contains(joined, "113 个「目标×T0类」组合") {
		t.Fatalf("真实回放应复算出历史缺口总量 113: %s", joined)
	}
	if !strings.Contains(joined, "cbm.gov.mm × CORS") || !strings.Contains(joined, "meb.gov.mm × CSRF") {
		t.Fatalf("真实回放应点名可见前缀内的历史缺口: %s", joined)
	}
}
