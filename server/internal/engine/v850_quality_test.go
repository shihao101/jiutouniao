package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/store"
)

// ---- v8.5.0 方案 v2 · 2.8 根域授权继承 ----
// 授权语义与授权书对齐：授权条目中的裸根域形态自动覆盖其子域（scope_subdomain_inherit
// 默认开启，可显式关闭回退 fail-closed 旧口径）。通用机制：不含任何项目专属形态。

// ① 根域授权继承子域直接放行（原口径：未登记子域被拦+开工单——机制性工单洪水的根因）
func TestV850RootInheritSubdomainAllowed(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-A", Name: "根域继承",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	if blocked, msg := o.scopeGate(p, "curl -s https://ops.example-lab.test/"); blocked {
		t.Fatalf("根域授权应继承子域 ops 直接放行: msg=%s", msg)
	}
	if blocked, msg := o.scopeGate(p, "curl -s https://a.b.example-lab.test/"); blocked {
		t.Fatalf("根域授权应继承深层子域: msg=%s", msg)
	}
	if aps, _ := st.ListApprovals(p.ID); len(aps) != 0 {
		t.Fatalf("继承放行不得生成授权扩展工单: %+v", aps)
	}
}

// ② 继承边界：后缀必须是点边界——evil-example-lab.test / example-lab.test.attacker.io 不得继承
func TestV850RootInheritBoundary(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-B", Name: "继承边界",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	for _, host := range []string{"evil-example-lab.test", "example-lab.test.attacker.io", "notexample-lab.test"} {
		blocked, msg := o.scopeGate(p, "curl -s http://"+host+"/")
		if !blocked || !strings.Contains(msg, "范围外") {
			t.Fatalf("非子域形态 %s 不得经继承放行: blocked=%v msg=%s", host, blocked, msg)
		}
	}
}

// ③ IP 形态不参与继承：根域授权不放行任意 IP（含 RFC1918）
func TestV850RootInheritNoIP(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-C", Name: "IP不继承",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	for _, ip := range []string{"10.168.11.121", "172.17.2.245", "9.9.9.9"} {
		if blocked, _ := o.scopeGate(p, "curl -s http://"+ip+"/"); !blocked {
			t.Fatalf("根域授权不得继承放行 IP %s", ip)
		}
	}
}

// ④ 旗标关闭回退旧口径：scope_subdomain_inherit=false 时未登记子域维持硬拦（fail-closed 可回退）
func TestV850RootInheritFlagOff(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.cfg.Guard.ScopeSubdomainInherit = boolPtr(false)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-D", Name: "旗标关闭",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	blocked, msg := o.scopeGate(p, "curl -s https://ops.example-lab.test/")
	if !blocked || !strings.Contains(msg, "范围外") {
		t.Fatalf("旗标关闭时未登记子域应维持硬拦: blocked=%v msg=%s", blocked, msg)
	}
}

// ⑤ in_scope 资产根域同样继承（授权条目=目标行+有授权依据的资产）
func TestV850RootInheritFromAsset(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-E", Name: "资产根域继承",
		Target: "10.0.0.1", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Type: "domain", Value: "corp.example-lab.test",
		ScopeStatus: "in_scope", ScopeEvidence: "项目授权清单", Source: "S1"})
	if blocked, msg := o.scopeGate(p, "curl -s https://portal.corp.example-lab.test/"); blocked {
		t.Fatalf("in_scope 资产根域应继承其子域: msg=%s", msg)
	}
	if blocked, _ := o.scopeGate(p, "curl -s https://other.example-lab.test/"); !blocked {
		t.Fatalf("未授权根域 other 的子域形态不得放行")
	}
}

// ⑥ 影子资产不复活：shadow_pending 资产仍被影子门拦（继承只对台账无记录的主机生效）
func TestV850RootInheritNotReviveShadow(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-F", Name: "影子不复活",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Type: "domain", Value: "shadow.example-lab.test",
		ScopeStatus: "shadow_pending", Source: "CT线索"})
	if msg := o.shadowAssetGate(p, "s2", "curl -s https://shadow.example-lab.test/", "run_command"); msg == "" {
		t.Fatalf("shadow_pending 资产必须仍被影子门拦截（继承不得复活影子资产）")
	}
}

// ⑦ www 双形态与 v6.1.0 口径兼容：授权 www.* 主目标自身访问仍放行；只授权 www.ops 时裸域仍拦
func TestV850RootInheritWwwCompat(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-G", Name: "www兼容",
		Target: "www.example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	if blocked, msg := o.scopeGate(p, "curl -s https://www.example-lab.test/admin"); blocked {
		t.Fatalf("www 主目标自身访问应放行: msg=%s", msg)
	}
	// 授权 www.example-lab.test 的根域形态是 www.example-lab.test——其继承面为 *.www.example-lab.test，
	// 裸域 example-lab.test 不在继承面内（www 剥前缀仅用于双形态精确匹配，不扩大继承根）
	if blocked, _ := o.scopeGate(p, "curl -s https://ops.example-lab.test/"); !blocked {
		t.Fatalf("授权 www.* 不得经继承放行根域下其他子域（继承根含 www. 时不剥离）")
	}
}

// ---- v8.5.0 方案 v2 · 2.9a 发现语料分级 ----
// 「授权跟着发现走」的发现收紧为引擎主动触达——第三方 OSINT 平台（crt.sh/fofa/quake/shodan/
// censys/wayback/grep.app/searchsploit/nvd 等）的聚合数据集输出不并入发现语料：证书透明度/
// 测绘平台命中 ≠ 引擎触达过该目标（聚焦任务实证 5 张工单全为此类误开：jquery.org/videojs.com
// 来自 bundle 依赖官网、218.32.67.141 来自同机 IP）。DNS/WHOIS 归属查询与主动探测证据维持原口径。
func TestV850PassiveSourceNotDiscovered(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-H", Name: "被动源不发现",
		Target: "10.0.0.1", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s1", Type: "command",
		Input:  `curl -s "https://crt.sh/?q=%25.example-lab.test&output=json"`,
		Output: `issuer_name":" Ops CA","common_name":"ops.example-lab.test"`,
		ApprovedBy: "auto"})
	if blocked, msg := o.scopeGate(p, "curl -s http://ops.example-lab.test/"); !blocked || strings.Contains(msg, "授权扩展工单") {
		t.Fatalf("crt.sh 聚合数据集输出不得作为立足点发现开工单: blocked=%v msg=%s", blocked, msg)
	}
	// 复核 I6 回归：OSINT 命中经「只记录不访问」写入 timeline/findings 后不得回灌发现语料
	_, _ = st.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "s1",
		Event: `被动记录：crt.sh 命中 legacy.example-lab.test（只记录不访问）`})
	if blocked, msg := o.scopeGate(p, "curl -s http://legacy.example-lab.test/"); !blocked || strings.Contains(msg, "授权扩展工单") {
		t.Fatalf("timeline 被动记录不得回灌发现语料开工单: blocked=%v msg=%s", blocked, msg)
	}
	// 对照：主动触达证据（扫描器响应留证）仍走发现→工单通道
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s2", Type: "command",
		Input: "httpx -l subs.txt -title", Output: "http://cdn.example-lab.test [200] [示例站]",
		ApprovedBy: "auto"})
	if blocked, msg := o.scopeGate(p, "curl -s http://cdn.example-lab.test/"); !blocked || !strings.Contains(msg, "授权扩展工单") {
		t.Fatalf("主动触达证据应维持发现→工单通道: blocked=%v msg=%s", blocked, msg)
	}
}

// ---- v8.5.0 方案 v2 · 2.9b 批量授权工单 + 频次熔断 ----
// 同批次命中的多个范围外目标归并为一张工单（targets 数组 + 批准一次登记全部），避免
// 实测 103 张逐主机工单的洪水；单项目工单数达熔断阈值即停止自动开单，移交人工批量裁决。
func TestV850BatchScopeExtensionTicket(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-I", Name: "批量工单",
		Target: "10.0.0.1", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s5", Type: "command",
		Input: "cat pwned.txt", Output: "fs01=172.33.0.40 nas02 172.33.0.41 cdn02 172.33.0.42", ApprovedBy: "auto"})
	blocked, msg := o.scopeGate(p, "curl -s http://172.33.0.40/ http://172.33.0.41/ http://172.33.0.42/")
	if !blocked || !strings.Contains(msg, "授权扩展工单") {
		t.Fatalf("批量范围外目标应走工单通道: blocked=%v msg=%s", blocked, msg)
	}
	aps, _ := st.ListApprovals(p.ID)
	if len(aps) != 1 {
		t.Fatalf("同批次 3 目标应归并为 1 张工单（原口径逐目标 3 张）: %d 张", len(aps))
	}
	if len(aps[0].Targets) != 3 || aps[0].Target != "172.33.0.40" {
		t.Fatalf("工单应含 targets 数组且 Target=首目标: %+v", aps[0])
	}
	// 批准回调逐目标登记：三个目标全部放行
	for _, tgt := range aps[0].Targets {
		if err := o.ApplyScopeExtension(p.ID, tgt); err != nil {
			t.Fatalf("批量登记失败 %s: %v", tgt, err)
		}
	}
	for _, tgt := range aps[0].Targets {
		if b, _ := o.scopeGate(p, "curl -s http://"+tgt+"/"); b {
			t.Fatalf("批量批准后 %s 应放行", tgt)
		}
	}
}

func TestV850ScopeExtensionTicketCap(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-J", Name: "工单熔断",
		Target: "10.0.0.1", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	// 预置已达熔断阈值的工单存量（10 张）
	for i := 0; i < 10; i++ {
		_, _ = st.AddApproval(&store.Approval{ProjectID: p.ID, Stage: "s6", Risk: "L2", Status: "pending",
			Mode: "manual", Kind: "scope_extension", Target: fmt.Sprintf("172.33.%d.%d", i/250, i%250+1)})
	}
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s5", Type: "command",
		Input: "cat pwned.txt", Output: "new host 172.34.0.99", ApprovedBy: "auto"})
	blocked, msg := o.scopeGate(p, "curl -s http://172.34.0.99/")
	if !blocked {
		t.Fatalf("熔断后目标仍须拦截")
	}
	aps, _ := st.ListApprovals(p.ID)
	if len(aps) != 10 {
		t.Fatalf("达到熔断阈值不得继续自动开单: 实际 %d 张", len(aps))
	}
	if !strings.Contains(msg, "熔断") || !strings.Contains(msg, "172.34.0.99") {
		t.Fatalf("熔断消息应点名目标并移交人工批量裁决: %s", msg)
	}
}

// ---- v8.5.0 方案 v2 · 2.7 ROE 红线确认一次化 ----
// ① 确认前豁免面收窄：纯本地只读预检放行留证，网络命令维持拦截（实测两项目 S1 首批
// command -v 类本地预检被拦，消耗确认延迟窗口）
func TestV850PreAckLocalReadonlyAllowed(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "", Authorized: true, ID: "P-V850-N", Name: "预检豁免",
		Target: "10.0.0.1", StrictScope: true}
	_ = st.SaveProject(p)
	if msg := o.governanceGates(p, "s2", "command -v dig host whois curl jq python3 2>&1; echo ---", "run_command", false); msg != "" {
		t.Fatalf("ROE 确认前本地只读预检应放行: %s", msg)
	}
	if msg := o.governanceGates(p, "s2", "ls evidence/ && cat /etc/hostname", "run_command", false); msg != "" {
		t.Fatalf("本地只读命令确认前应放行: %s", msg)
	}
	// 网络命令与写语义命令维持拦截（s2 阶段隔离 ROE 门本身行为，S1 阶段门独立职责）
	if msg := o.governanceGates(p, "s2", "whois 10.0.0.1", "run_command", false); msg == "" || !strings.Contains(msg, "ROE 红线确认") {
		t.Fatalf("确认前网络命令应维持拦截: %s", msg)
	}
	if msg := o.governanceGates(p, "s2", "curl -s http://10.0.0.1/", "run_command", false); msg == "" || !strings.Contains(msg, "ROE 红线确认") {
		t.Fatalf("确认前带 scheme 命令应维持拦截: %s", msg)
	}
	// 复核 I1 回归：确认前本地写语义命令不得经豁免面放行
	if msg := o.governanceGates(p, "s2", "echo pwned > /root/.ssh/authorized_keys", "run_command", false); msg == "" || !strings.Contains(msg, "ROE 红线确认") {
		t.Fatalf("确认前本地写语义命令（重定向）应维持拦截: %s", msg)
	}
	if msg := o.governanceGates(p, "s2", "find . -name '*.json' -delete", "run_command", false); msg == "" || !strings.Contains(msg, "ROE 红线确认") {
		t.Fatalf("确认前本地写语义命令（-delete）应维持拦截: %s", msg)
	}
}

// ② 存量项目一次性单击确认：authorized=true 且未置位 → ConfirmROEAck 置位+留痕+幂等；
// 未授权项目拒绝
func TestV850ConfirmROEAck(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "", Authorized: true, ID: "P-V850-O", Name: "存量确认",
		Target: "x.test", StrictScope: true}
	_ = st.SaveProject(p)
	if err := o.ConfirmROEAck(p.ID); err != nil {
		t.Fatalf("存量项目单击确认失败: %v", err)
	}
	got, _ := st.GetProject(p.ID)
	if strings.TrimSpace(got.ROEAcknowledgedAt) == "" {
		t.Fatalf("单击确认后 ROEAcknowledgedAt 未持久化")
	}
	if err := o.ConfirmROEAck(p.ID); err != nil {
		t.Fatalf("重复确认应幂等: %v", err)
	}
	pUn := &store.Project{ROEAcknowledgedAt: "", Authorized: false, ID: "P-V850-P", Name: "未授权", Target: "x.test"}
	_ = st.SaveProject(pUn)
	if err := o.ConfirmROEAck(pUn.ID); err == nil {
		t.Fatalf("未授权项目不得经单击确认置位 ROE 红线")
	}
}

// ③ 启动置位一致性审计：创建未置位（旁路/回退）不得静默——时间线告警留痕
func TestV850ROEAckStartupAudit(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "", Authorized: true, ID: "P-V850-Q", Name: "置位审计", Target: "x.test"}
	_ = st.SaveProject(p)
	o.roeAckStartupAudit(p)
	tls, _ := st.ListTimeline(p.ID)
	found := false
	for _, e := range tls {
		if strings.Contains(e.Event, "ROE") && strings.Contains(e.Event, "置位") {
			found = true
		}
	}
	if !found {
		t.Fatalf("启动时 ROEAcknowledgedAt 缺失必须时间线告警，不得静默走屏障")
	}
	// 已置位项目不产生噪音告警
	p2 := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-R", Name: "已置位", Target: "x.test"}
	_ = st.SaveProject(p2)
	n := len(mustTimeline(t, st, p2.ID))
	o.roeAckStartupAudit(p2)
	if len(mustTimeline(t, st, p2.ID)) != n {
		t.Fatalf("已置位项目不应产生置位审计告警")
	}
}

// ④ 屏障等待超时→阶段暂停：不重试复述空转，人工确认后重跑续接
func TestV850BarrierTimeoutPausesStage(t *testing.T) {
	o, st := v48Orchestrator(t)
	o.cfg.Engine.BarrierTimeoutSec = 1
	p := &store.Project{ROEAcknowledgedAt: "", Authorized: true, ID: "P-V850-S", Name: "屏障超时",
		Target: "x.test", StrictScope: true}
	_ = st.SaveProject(p)
	p.StageStates = map[string]*store.StageState{"s1": {Status: "running"}}
	msg := o.requestROEAck(context.Background(), p, "s1", "请确认四要素")
	stt := p.StageStates["s1"]
	if stt.Status != "paused" || !strings.Contains(stt.PauseReason, "ROE") {
		t.Fatalf("屏障超时应置阶段 paused（不重试空转）: status=%s reason=%s", stt.Status, stt.PauseReason)
	}
	if !strings.Contains(msg, "paused") {
		t.Fatalf("返回消息应告知阶段已暂停: %s", msg)
	}
}

func mustTimeline(t *testing.T, st *store.Store, projectID string) []*store.TimelineEvent {
	t.Helper()
	tls, err := st.ListTimeline(projectID)
	if err != nil {
		t.Fatalf("ListTimeline: %v", err)
	}
	return tls
}

// ---- v8.5.0 方案 v2 · 4.6 目标提取降噪 ----
// 代码语境 token 不再被解析为网络目标：保留 TLD 裸 token（key.test——eval(key.test) 属性
// 访问实证开单）、函数调用形态（m.group( ——[m.group] 正则片段实证开单）、ssh 无点主机名。
// 真实域名/URL host 提取不受影响（对照组）。
func TestV850TargetExtractionDenoise(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", ID: "P-V850-T", Name: "提取降噪",
		Target: "10.0.0.1", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s4", Type: "command",
		Input: "cat src.js", Output: "eval(key.test) const re=/[m.group]/ bksy", ApprovedBy: "auto"})
	if blocked, msg := o.scopeGate(p, `grep -n "eval(key.test)" src.js`); blocked {
		t.Fatalf("保留 TLD 裸 token 不得作为范围外目标拦截: %s", msg)
	}
	// 复核 C1 回归：注释尾巴的代码语境出现不得洗白命令主体的网络对端出现
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s5", Type: "command",
		Input: "cat targets.txt", Output: "primary target evilcorp.example", ApprovedBy: "auto"})
	if blocked, msg := o.scopeGate(p, `nmap evilcorp.example # ctx: evilcorp.example(x)`); !blocked || !strings.Contains(msg, "范围外") {
		t.Fatalf("注释尾巴不得洗白命令主体的范围外目标（C1 绕过面）: blocked=%v msg=%s", blocked, msg)
	}
	// 复核 C1 对照：靶场保留 TLD 的连接意图保持提取拦截（语境化保留 TLD）
	if blocked, _ := o.scopeGate(p, "nmap other.test"); !blocked {
		t.Fatalf("保留 TLD 连接意图（nmap other.test）应保持提取拦截")
	}
	if blocked, msg := o.scopeGate(p, `python3 -c "print(m.group(1))"`); blocked {
		t.Fatalf("函数调用形态 m.group( 不得作为范围外目标拦截: %s", msg)
	}
	if blocked, msg := o.scopeGate(p, "ssh admin@bksy 'uname -a'"); blocked {
		t.Fatalf("ssh 无点主机名不得作为范围外目标拦截: %s", msg)
	}
	// 对照组：真实域名 URL host 提取与拦截不受降噪影响
	_, _ = st.AddEvidence(&store.EvidenceRecord{ProjectID: p.ID, Stage: "s5", Type: "command",
		Input: "cat targets.txt", Output: "host cdn.evilcorp.example", ApprovedBy: "auto"})
	if blocked, msg := o.scopeGate(p, "curl -s http://cdn.evilcorp.example/"); !blocked || !strings.Contains(msg, "范围外") {
		t.Fatalf("真实域名目标提取不得被降噪误伤: blocked=%v msg=%s", blocked, msg)
	}
}

// ---- v8.5.0 方案 v2 · 2.1 报告-账本回写门 ----
// S8 收口后的补测轮产出（post_closure 记录）必须在报告中有增补归宿——报告版本递增并设
// 「报告增补记录」节逐条列出（实测 F-C5473D6B72 滞留 deliverables 不入报告的账本滞后形态）。
func TestV850PostClosureReportGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-U",
		Name: "回写门", Target: "x.test", StrictScope: true,
		StageStates: map[string]*store.StageState{"s8": {Status: "done"}}}
	_ = st.SaveProject(p)
	// S8 已收口 → AddFinding 自动 post_closure（store 层单一事实源）
	id, err := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s9x", Title: "补测新增：eval sink 链路", Severity: "低", Confidence: "确证"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = o.exec.WriteFile(p.ID, "report.md", "# 渗透测试报告\n\n## 发现\n\nR-01 某发现详情\n")
	issues := o.deterministicGate(p, "s8")
	found := false
	for _, is := range issues {
		if strings.Contains(is, "报告增补记录") && strings.Contains(is, "post_closure") {
			found = true
		}
	}
	if !found {
		t.Fatalf("存在 post_closure 记录而报告无增补归宿应触发回写门: %v", issues)
	}
	// 报告补设增补记录节并引用 F- 编号 → 门通过
	_, _ = o.exec.WriteFile(p.ID, "report.md", "# 渗透测试报告\n\nreport_version: 1.1\n\n## 报告增补记录\n\n- "+id+" 补测新增：eval sink 链路（影响修订见对应条目）\n\n## 发现\n\nR-01 某发现详情\n")
	issues2 := o.deterministicGate(p, "s8")
	for _, is := range issues2 {
		if strings.Contains(is, "报告增补记录") && strings.Contains(is, "post_closure") {
			t.Fatalf("报告含增补记录节后回写门应通过: %v", issues2)
		}
	}
}

// ---- v8.5.0 方案 v2 · 4.1 L0 舰队基线门 + 4.3 三态退出 ----
// tested 主机的 L0 低本高产出探针族（bundle/sourcemap、敏感路径簇、管理面、安全头、方法位）
// 未跑或未留痕 → 拦截并点名 主机×缺失家族（deep.pccu 漏报的直接机制修复）；
// 「按需深化」类开放承诺无复测卡/VT 归宿 → 拦截（承诺必须三态退出）。
// v850 L0 门夹具：六主机（≥门阈值 5），a 部分留痕 / b 五族全留痕。
func v810HostFixtureWithCov(t *testing.T) (*Orchestrator, *store.Project) {
	t.Helper()
	o, _ := v48Orchestrator(t)
	p := v810HostFixture(t, o)
	v810AddCov(o, p, "a.example.com", "信息泄露·source map", "no_issue_found", "negative_valid", "L0 基线：source map 404 构建期剥离")
	v810AddCov(o, p, "a.example.com", "全站安全响应头基线", "no_issue_found", "negative_valid", "L0 基线：安全响应头采样")
	v810AddCov(o, p, "b.example.com", "信息泄露·source map", "no_issue_found", "negative_valid", "L0 基线：source map 探测")
	v810AddCov(o, p, "b.example.com", "信息泄露·敏感路径簇", "no_issue_found", "negative_valid", "L0 基线：敏感路径簇探测")
	v810AddCov(o, p, "b.example.com", "信息泄露·管理面", "no_issue_found", "negative_valid", "L0 基线：管理面与默认入口")
	v810AddCov(o, p, "b.example.com", "全站安全响应头基线", "no_issue_found", "negative_valid", "L0 基线：安全响应头采样")
	v810AddCov(o, p, "b.example.com", "WebDAV·方法位", "no_issue_found", "negative_valid", "L0 基线：方法位与目录列举")
	return o, p
}

func TestV850L0FleetBaselineGate(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	// a.example.com：tested 但 L0 家族留痕不全（仅 sourcemap+安全头，缺敏感路径/管理面/方法位）
	// b.example.com：tested 且 L0 五族全留痕 → 不点名
	issues := o.l0BaselineIssues(p, "s4")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "a.example.com") {
		t.Fatalf("tested 主机 L0 家族留痕不全应被点名: %s", joined)
	}
	for _, fam := range []string{"敏感路径", "管理面", "方法位"} {
		if !strings.Contains(joined, fam) {
			t.Fatalf("缺失家族 %s 应在拦截清单: %s", fam, joined)
		}
	}
	if strings.Contains(joined, "b.example.com") {
		t.Fatalf("L0 五族全留痕的主机不应被点名: %s", joined)
	}
}

func TestV850L0PositivePromotesDeepening(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	// L0 家族阳性（sourcemap vulnerable）→ 升级深化队列提示留痕（时间线）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://c.example.com/static/js/main.js.map", VulnClass: "信息泄露·source map",
		Status: "vulnerable", Notes: "L0 基线：c.example.com source map 匿名可下载（15MB 密钥材料）"})
	o.l0BaselineIssues(p, "s4")
	tls, _ := o.store.ListTimeline(p.ID)
	promoted := false
	for _, e := range tls {
		if strings.Contains(e.Event, "L0 阳性") && strings.Contains(e.Event, "c.example.com") && strings.Contains(e.Event, "深化") {
			promoted = true
		}
	}
	if !promoted {
		t.Fatalf("L0 家族阳性应留痕纳入 L2/L3 深化队列")
	}
}

func TestV850OpenPromiseBan(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	// 开放承诺：「S5 可按需深化」无复测卡/VT 归宿 → 拦截
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://h.example.com/", VulnClass: "T0 最小探针", Status: "no_issue_found",
		ObservedResult: "negative_valid", Notes: "T0 层真阴性；S5 可按需深化"})
	issues := o.openPromiseIssues(p, "s4")
	if len(issues) == 0 {
		t.Fatalf("无归宿的「按需深化」开放承诺应被拦截")
	}
	// 带复测卡/VT 归宿的深化记录 → 不拦
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://i.example.com/", VulnClass: "T0 最小探针", Status: "needs_follow_up",
		Notes: "S5 可按需深化——已挂复测卡 VT-V850X（deferred，启动条件=封锁解除）"})
	issues2 := o.openPromiseIssues(p, "s4")
	for _, is := range issues2 {
		if strings.Contains(is, "i.example.com") {
			t.Fatalf("带 VT/复测卡归宿的深化不应被拦: %s", is)
		}
	}
}

// ---- v8.5.0 方案 v2 · 后批次：2.2/2.4/2.6/4.4 门 + 3.1/3.4/4.2 上下文注入 + 2.3 统计漂移 ----

// 2.2 交付物完成度门：未回填占位符/待填标记阻塞收口；引用 evidence 路径存在性
func TestV850DeliverableLintGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-V", Name: "交付物门", Target: "x.test"}
	_ = st.SaveProject(p)
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-补测报告.md", "# 补测报告\n\n结果：<!-- ENUM_RESULT -->\n结论：（待填）\n证据：evidence/s4b2-x.json\n")
	issues := o.deliverableLintIssues(p, "s7")
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "ENUM_RESULT") || !strings.Contains(joined, "待填") {
		t.Fatalf("未回填占位符应被点名: %s", joined)
	}
	if !strings.Contains(joined, "evidence/s4b2-x.json") {
		t.Fatalf("引用不存在的 evidence 路径应被点名: %s", joined)
	}
	// 占位符回填 + evidence 路径产物补齐 → 通过（两维度分别闭环）
	_, _ = o.exec.WriteFile(p.ID, "evidence/s4b2-x.json", "{}")
	_, _ = o.exec.WriteFile(p.ID, "deliverables/s7-补测报告.md", "# 补测报告\n\n结果：0 命中\n证据：evidence/s4b2-x.json\n")
	if issues2 := o.deliverableLintIssues(p, "s7"); len(issues2) != 0 {
		t.Fatalf("占位符回填+路径存在后应通过: %v", issues2)
	}
}

// 2.4 工单硬闭环：approved L2 工单必须有使用痕迹或作废申报——缺一阻塞收口
func TestV850TicketHardClosureGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-W", Name: "工单闭环", Target: "x.test"}
	_ = st.SaveProject(p)
	apID, _ := st.AddApproval(&store.Approval{ProjectID: p.ID, Stage: "s5", Risk: "L2", Status: "approved", Mode: "manual", Action: "写面验证"})
	issues := o.ticketClosureIssues(p, "s7")
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, "\n"), apID) {
		t.Fatalf("已批准工单无使用痕迹/作废申报应被点名: %v", issues)
	}
	// 作废申报留痕 → 通过
	_, _ = st.AddTimeline(&store.TimelineEvent{ProjectID: p.ID, Stage: "s7", Event: "工单作废申报 " + apID + "：写接口实测证伪后放弃"})
	if issues2 := o.ticketClosureIssues(p, "s7"); len(issues2) != 0 {
		t.Fatalf("作废申报后应通过: %v", issues2)
	}
	// 复核 I4 回归：scope-extension 资产只洗白其目标对应的工单，不得整体放水
	ap2ID, _ := st.AddApproval(&store.Approval{ProjectID: p.ID, Stage: "s5", Risk: "L2", Status: "approved", Mode: "manual",
		Kind: "scope_extension", Target: "172.33.0.77", Targets: []string{"172.33.0.77"}, Action: "【授权扩展】允许访问 172.33.0.77"})
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s6", Type: "scope-extension", Value: "172.33.0.99",
		Source: "scope-extension-approval", ScopeStatus: "in_scope", ScopeEvidence: "授权扩展工单批准"})
	issues3 := o.ticketClosureIssues(p, "s7")
	if !strings.Contains(strings.Join(issues3, "\n"), ap2ID) {
		t.Fatalf("登记资产与工单目标不匹配时该工单仍应被点名: %v", issues3)
	}
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Stage: "s6", Type: "scope-extension", Value: "172.33.0.77",
		Source: "scope-extension-approval", ScopeStatus: "in_scope", ScopeEvidence: "授权扩展工单批准"})
	if issues4 := o.ticketClosureIssues(p, "s7"); len(issues4) != 0 {
		t.Fatalf("登记资产匹配工单目标后应通过: %v", issues4)
	}
}

// 2.6 多项目交叉对账：同根域兄弟项目有发现时，报告须设交叉对账呈现
func TestV850RegistrableBaseMultiSuffix(t *testing.T) {
	if b := registrableBase("henetc.edu.cn"); b != "henetc.edu.cn" {
		t.Fatalf(".edu.cn 多段后缀应归并到 henetc.edu.cn 而非 edu.cn: %s", b)
	}
	if b := registrableBase("deep.univ.edu.cn"); b != "univ.edu.cn" {
		t.Fatalf("deep.univ.edu.cn 基域应为 univ.edu.cn: %s", b)
	}
	if b := registrableBase("site.co.uk"); b != "site.co.uk" {
		t.Fatalf(".co.uk 多段后缀: %s", b)
	}
	if b := registrableBase("univ.example.edu"); b != "example.edu" {
		t.Fatalf("普通双段回退: %s", b)
	}
}

func TestV850SiblingReconGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p1 := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-X1", Name: "全域", Target: "univ.example.edu"}
	_ = st.SaveProject(p1)
	p2 := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-X2", Name: "聚焦", Target: "deep.univ.example.edu"}
	_ = st.SaveProject(p2)
	_, _ = st.AddFinding(&store.Finding{ProjectID: p2.ID, Title: "生产 source map 完整泄露", Severity: "高", Confidence: "确证"})
	_, _ = o.exec.WriteFile(p1.ID, "report.md", "# 报告\n\nR-01 某发现\n")
	issues := o.siblingReconIssues(p1, "s8")
	if len(issues) == 0 {
		t.Fatalf("同根域兄弟项目有 findings 时报告应设交叉对账呈现")
	}
	_, _ = o.exec.WriteFile(p1.ID, "report.md", "# 报告\n\nR-01 某发现\n\n## 交叉对账\n\n兄弟项目 P-V850-X2 发现 1 条（source map 泄露）已对账引用\n")
	if issues2 := o.siblingReconIssues(p1, "s8"); len(issues2) != 0 {
		t.Fatalf("报告含交叉对账节后应通过: %v", issues2)
	}
}

// 4.4 specA A1 自动测绘门：范围内有 AI 特征资产而 specA 零覆盖单元 → 拦截
func TestV850SpecAA1Gate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-Y", Name: "A1门", Target: "x.test"}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Type: "AI应用", Value: "n8n.x.test", ScopeStatus: "in_scope", ScopeEvidence: "授权清单"})
	if issues := o.specAA1Issues(p, "specA"); len(issues) == 0 {
		t.Fatalf("AI 资产在场而 specA 零测绘应拦截")
	}
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "specA", Endpoint: "GET /{LLM 路径族}", VulnClass: "LLM01提示注入", Status: "ruled_out", ObservedResult: "negative_valid", Notes: "A1 测绘：路径探针全 404"})
	if issues2 := o.specAA1Issues(p, "specA"); len(issues2) != 0 {
		t.Fatalf("specA 有 A1 测绘单元后应通过: %v", issues2)
	}
}

// 3.4 复测卡队列上下文注入：deferred/pending VT 带启动条件呈现给模型
func TestV850RetestQueueContext(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-Z", Name: "复测队列", Target: "x.test"}
	_ = st.SaveProject(p)
	_, _ = st.AddVT(&store.VerificationTask{ProjectID: p.ID, Title: "7269 溢出判定", Status: "deferred", StartConditions: "封锁解除", ReadyAssets: "poc/probe.py", Note: "待窗口"})
	note := o.retestQueueNote(p)
	if !strings.Contains(note, "7269 溢出判定") || !strings.Contains(note, "封锁解除") {
		t.Fatalf("复测卡队列应呈现标题与启动条件: %s", note)
	}
}

// 3.1 通道池上下文注入：配置出口池清单呈现
func TestV850ChannelPoolContext(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZA", Name: "通道池", Target: "x.test"}
	_ = st.SaveProject(p)
	o.cfg.Engine.ChannelPool = []string{"http://10.0.0.9:3128", "http://10.0.0.10:3128"}
	note := o.channelPoolNote(p)
	if !strings.Contains(note, "备用出口池") || !strings.Contains(note, "10.0.0.9:3128") {
		t.Fatalf("通道池应注入上下文: %s", note)
	}
	o.cfg.Engine.ChannelPool = nil
	if n2 := o.channelPoolNote(p); strings.Contains(n2, "备用出口池") {
		t.Fatalf("未配置时不得注入通道池块")
	}
}

// 4.2 主机类别标注提醒（上下文注入，提示级）
func TestV850HostClassAdvisory(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZB", Name: "类别提醒", Target: "x.test"}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Type: "域名", Value: "a.x.test", ScopeStatus: "in_scope", ScopeEvidence: "授权清单"})
	note := o.hostClassAdvisory(p)
	if !strings.Contains(note, "a.x.test") {
		t.Fatalf("未标注类别的 in_scope 主机应出现在类清单提醒: %s", note)
	}
}

// 2.3 统计漂移：S8 关键数字块带统计时点与收口后新增计数
func TestV850StatsDriftNote(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZC", Name: "统计漂移",
		Target: "x.test", StageStates: map[string]*store.StageState{"s8": {Status: "done"}}}
	_ = st.SaveProject(p)
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Endpoint: "GET /late", VulnClass: "信息泄露", Status: "vulnerable"})
	note := o.statsDriftNote(p)
	if !strings.Contains(note, "统计时点") || !strings.Contains(note, "收口后新增单元 1") {
		t.Fatalf("关键数字须带统计时点与收口后新增计数: %s", note)
	}
}

// 4.5 修复验证类复测卡断言脚本门：deferred/pending 且标题含「修复」的 VT 必须附就绪
// 断言脚本（poc/ 下引用 VT 编号或 ReadyAssets 声明），客户修复通知后一键回归
func TestV850RetestAssertionScriptGate(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZD", Name: "断言脚本门", Target: "x.test"}
	_ = st.SaveProject(p)
	vtID, _ := st.AddVT(&store.VerificationTask{ProjectID: p.ID, Title: "R-3 修复验证：source map 删除与密钥轮换", Status: "pending", StartConditions: "客户修复上线通知"})
	if issues := o.retestAssertionIssues(p, "s7"); len(issues) == 0 || !strings.Contains(strings.Join(issues, "\n"), vtID) {
		t.Fatalf("修复验证复测卡无断言脚本应被点名: %v", issues)
	}
	// 补就绪脚本（poc/ 下含 VT 编号引用）→ 通过
	_, _ = o.exec.WriteFile(p.ID, "poc/retest-"+strings.ToLower(vtID)+".sh", "#!/bin/sh\n# retest for "+vtID+"\necho 404 probe\n")
	if issues2 := o.retestAssertionIssues(p, "s7"); len(issues2) != 0 {
		t.Fatalf("断言脚本就绪后应通过: %v", issues2)
	}
}

// 3.2 作业产物校验：命令含 -o 落盘参数而产物缺失 → finished 判定降级 failed（防假成功）
func TestV850AsyncOutputValidation(t *testing.T) {
	o, _ := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZE", Name: "产物校验", Target: "x.test"}
	_ = o.store.SaveProject(p)
	if !o.asyncJobOutputValid(p, "nmap -sV 10.0.0.1") {
		t.Fatalf("无落盘参数的作业不校验产物")
	}
	if o.asyncJobOutputValid(p, "ffuf -u https://x/FUZZ -w w.txt -o results.json") {
		t.Fatalf("产物缺失应判不通过")
	}
	_, _ = o.exec.WriteFile(p.ID, "results.json", "{\"results\":[]}")
	if !o.asyncJobOutputValid(p, "ffuf -u https://x/FUZZ -w w.txt -o results.json") {
		t.Fatalf("产物存在非空应判通过")
	}
}

// 3.3 封禁信号检测：批量输出命中限速/封禁形态 → 立即冷却
func TestV850BanSignalCooldown(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZF", Name: "封禁信号", Target: "x.test"}
	_ = st.SaveProject(p)
	note := o.batchResultFeedback(p, "s4", "ffuf -u https://x/FUZZ -w w.txt", "429 Too Many Requests ...", 0)
	if !strings.Contains(note, "静默冷却") {
		t.Fatalf("封禁信号应触发立即冷却: %s", note)
	}
	// 良性输出不触发
	note2 := o.batchResultFeedback(p, "s4", "ffuf -u https://x/FUZZ -w w.txt", "http://a.example.net [200] [title] page content long enough for the shell heuristic check", 0)
	if strings.Contains(note2, "静默冷却") {
		t.Fatalf("良性输出不得触发封禁冷却: %s", note2)
	}
}

// ---- 复核补充轮：G-A 类清单注册表 / G-B 分层披露 / G-C 前端入口（前端 build 门验证） ----

// 4.2 类清单缺口披露：已标注类别主机按最低测试集对账，缺族点名
func TestV850HostClassGapNote(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-ZG", Name: "类清单", Target: "x.test"}
	_ = st.SaveProject(p)
	_, _ = st.AddAsset(&store.Asset{ProjectID: p.ID, Type: "域名", Value: "spa.x.test", ScopeStatus: "in_scope",
		ScopeEvidence: "授权清单", Metadata: map[string]string{"class": "SPA/前端应用"}})
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://spa.x.test/static/js/main.js.map", VulnClass: "信息泄露·source map",
		Status: "no_issue_found", ObservedResult: "negative_valid", Notes: "source map 探测 404；js bundle 下载核验完成"})
	note := o.hostClassGapNote(p)
	if !strings.Contains(note, "spa.x.test") {
		t.Fatalf("已标注主机类清单缺口应披露: %s", note)
	}
	// 补齐类清单留痕（api/安全响应头族）→ 缺口收敛
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://spa.x.test/api/status", VulnClass: "API 匿名面", Status: "no_issue_found",
		Notes: "api 匿名面探测 + 安全响应头基线采样"})
	note2 := o.hostClassGapNote(p)
	if strings.Contains(note2, "spa.x.test") {
		t.Fatalf("类清单留痕补齐后缺口应收敛: %s", note2)
	}
}

// 4.3 分层披露：主机七桶统计块带 L0 五族账本行
func TestV850L0TierDisclosure(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	block := o.hostBucketStatsBlock(p)
	if !strings.Contains(block, "L0 基线（五探针族）") {
		t.Fatalf("七桶统计块应带 L0 分层账: %s", block)
	}
	// a.example.com 部分留痕 → 缺口点名；b 全留痕 → 全留痕计数含 b
	if !strings.Contains(block, "a.example.com 缺") {
		t.Fatalf("L0 缺口主机应在分层账中点名: %s", block)
	}
	if !strings.Contains(block, "全留痕 1/") {
		t.Fatalf("全留痕计数应含 b.example.com: %s", block)
	}
}

// ---- 复核补充轮 H1-H5 回归 ----

// H1：根域继承放行首次留痕——同主机去重，不同主机各留一条
func TestV850InheritAllowAudit(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-H1", Name: "继承留痕",
		Target: "example-lab.test", ExecutionProfile: "redteam", StrictScope: true}
	_ = st.SaveProject(p)
	_, _ = o.scopeGate(p, "curl -s https://ops.example-lab.test/")
	_, _ = o.scopeGate(p, "curl -s https://ops.example-lab.test/api") // 同主机第二次不留痕
	_, _ = o.scopeGate(p, "curl -s https://cdn.example-lab.test/")   // 不同主机留痕
	streams, _, _ := st.ListStream(p.ID, 0)
	inh := 0
	for _, r := range streams {
		if strings.Contains(r.Text, "经根域授权继承放行") {
			inh++
		}
	}
	if inh != 2 {
		t.Fatalf("继承放行首次留痕应按主机去重（2 台主机 2 条）: 实际 %d", inh)
	}
}

// H2：兄弟项目覆盖我方未测移交项的对账注入
func TestV850SiblingCoverageNote(t *testing.T) {
	o, st := v48Orchestrator(t)
	p1 := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-H2A", Name: "全域", Target: "univ.example.edu"}
	_ = st.SaveProject(p1)
	p2 := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-H2B", Name: "聚焦", Target: "deep.univ.example.edu"}
	_ = st.SaveProject(p2)
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p1.ID, Stage: "s4",
		Endpoint: "GET /api/v2/user", Param: "uid", VulnClass: "越权", Status: "needs_follow_up", Notes: "无凭据移交"})
	_, _ = st.UpsertCoverage(&store.CoverageEntry{ProjectID: p2.ID, Stage: "s4",
		Endpoint: "GET /api/v2/user", Param: "uid", VulnClass: "越权", Status: "ruled_out", Notes: "同构面已测终态"})
	note := o.siblingCoverageNote(p1)
	if !strings.Contains(note, "已由兄弟项目 P-V850-H2B") {
		t.Fatalf("我方未测项被兄弟终态覆盖应对账披露: %s", note)
	}
}

// H3：post_closure_round 来源标记
func TestV850PostClosureRef(t *testing.T) {
	_, st := v48Orchestrator(t)
	p := &store.Project{ROEAcknowledgedAt: "2026-11-30T00:00:00Z", Authorized: true, ID: "P-V850-H3", Name: "来源标记",
		Target: "x.test", StageStates: map[string]*store.StageState{"s8": {Status: "done"}}}
	_ = st.SaveProject(p)
	id, _ := st.AddFinding(&store.Finding{ProjectID: p.ID, Stage: "s9x", Title: "H3 来源标记验证", Severity: "低", Confidence: "确证"})
	fs, _ := st.ListFindings(p.ID)
	for _, f := range fs {
		if f.ID == id {
			if !f.PostClosure || f.PostClosureRef != "s9x" {
				t.Fatalf("post_closure_round 应=写入方 stage: ref=%q", f.PostClosureRef)
			}
		}
	}
}

// H4：L2 类清单聚合账入七桶统计
func TestV850L2ClassStatsLine(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	// 构造：a.example.com 标注 SPA 且五族全留痕 → 全项 1/1
	assets, _ := o.store.ListAssetsCached(p.ID)
	for _, a := range assets {
		if a.Value == "a.example.com" {
			a.Metadata = map[string]string{"class": "SPA/前端应用"}
			_ = o.store.UpdateAsset(a)
		}
	}
	// 补 api + 安全响应头族（source map/js bundle 已有）
	_, _ = o.store.UpsertCoverage(&store.CoverageEntry{ProjectID: p.ID, Stage: "s4",
		Endpoint: "https://a.example.com/api/status", VulnClass: "API 匿名面", Status: "no_issue_found",
		Notes: "api 匿名面探测 + 安全响应头基线采样"})
	block := o.hostBucketStatsBlock(p)
	if !strings.Contains(block, "L2 类清单：全项留痕 1/1") {
		t.Fatalf("L2 类清单聚合账应出现在七桶统计块: %s", block)
	}
}

// H5：L0 基线要求上下文前置
func TestV850L0ContextNote(t *testing.T) {
	o, p := v810HostFixtureWithCov(t)
	note := o.l0BaselineContextNote(p)
	if !strings.Contains(note, "五探针族") || !strings.Contains(note, "全族留痕 1") {
		t.Fatalf("L0 基线要求应注入上下文并带当前账: %s", note)
	}
}

// ---- 复核补充轮：CreateProject 字段漏拷修复（ROEAcknowledgedAt 家族第 2 例，ModelID 同型） ----

// 创建时置位的时间戳必须随项目持久化——否则 E4 创建页确认被静默丢弃，每次启动都触发
// 置位审计+人工屏障（实测：新建任务出现「创建未置位」审计与 E4 跳过消息先后出现）
func TestV850CreateProjectPreservesRoeAck(t *testing.T) {
	o, st := v48Orchestrator(t)
	in := &store.Project{ID: "P-V850-H4A", Name: "创建置位", Target: "x.test", Authorized: true,
		ROEAcknowledgedAt: "2026-12-01T00:00:00Z"}
	got, err := o.CreateProject(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.ROEAcknowledgedAt != "2026-12-01T00:00:00Z" {
		t.Fatalf("CreateProject 不得丢弃 ROEAcknowledgedAt（E4 创建页确认是唯一确认点）: %q", got.ROEAcknowledgedAt)
	}
	db, _ := st.GetProject(got.ID)
	if db.ROEAcknowledgedAt != "2026-12-01T00:00:00Z" {
		t.Fatalf("持久化后时间戳丢失: %q", db.ROEAcknowledgedAt)
	}
	// 联动：已置位项目启动时不得触发置位审计
	n := len(mustTimeline(t, st, got.ID))
	o.roeAckStartupAudit(db)
	if len(mustTimeline(t, st, got.ID)) != n {
		t.Fatalf("创建置位的项目启动不应触发置位审计告警")
	}
}
