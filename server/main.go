// 九头鸟（鬼車）—— 通用型、实战型 AI 渗透测试智能体引擎。
//
// 架构：主控（真头）+ 9 阶段专家头 + 专项 A/B1/B2；Go 并发引擎 + OpenAI 兼容 LLM +
// 审批矩阵 + 全量证据链 + Web 控制台。仅用于书面授权的渗透测试场景。
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/crypto"
	"jiutouniao/internal/engine"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"

	"jiutouniao/internal/tools"
	"jiutouniao/internal/version"
	"jiutouniao/internal/web"
)

func main() {
	cfgPath := flag.String("config", "config.json", "配置文件路径")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("加载配置: %v", err)
	}
	// v6.1.0（S1 修复方案⑨）：配置文件明文凭据迁移提示（不含值）——凭据请经环境变量
	// ADMIN_PASSWORD_HASH（推荐）/ADMIN_PASSWORD/AUTH_TOKEN/LLM_API_KEY 注入，配置文件留空。
	if cfg.HasInlineSecrets() {
		log.Printf("⚠ 配置文件仍含明文凭据字段（llm.api_key/auth_token/admin_password）——v6.1.0 起默认密码不再回填；请迁移至环境变量并清空配置文件后重启（本提示不显示具体值）")
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("打开存储: %v", err)
	}
	defer st.Close()

	var client llm.Client
	if cfg.LLM.Mock {
		log.Println("LLM: Mock 模式（演示用，不调用真实模型）")
		client = llm.NewMock()
	} else {
		protocol := strings.ToLower(strings.TrimSpace(cfg.LLM.Protocol))
		// v6.0.1 P1：LLM 时限/重试参数从 config 注入（原 900s 硬编码；实证网关静默时主循环冻结 15 分钟）
		llmOpts := llm.Options{
			RequestTimeoutSec: cfg.LLM.RequestTimeoutSec,
			MaxRetries:        cfg.LLM.MaxRetries,
			RetryBaseSec:      cfg.LLM.RetryBaseSec,
			RetryMaxSec:       cfg.LLM.RetryMaxSec,
			ResponseMaxBytes:  cfg.LLM.ResponseMaxBytes,
		}
		switch protocol {
		case "anthropic":
			// v7.5.0（B1）：cache_enabled=true 时请求加前缀缓存标记（先经 cmd/probe1937 探测网关支持）
			llmOpts.CacheControl = config.FlagOrDefault(cfg.LLM.CacheEnabled, false)
			log.Printf("LLM: Anthropic 协议 %s 模型=%s 请求预算=%ds cache_control=%v", cfg.LLM.BaseURL, cfg.LLM.Model, cfg.LLM.RequestTimeoutSec, llmOpts.CacheControl)
			client = llm.NewAnthropicWithOptions(cfg.LLM.BaseURL, cfg.LLM.APIKey, llmOpts)
		case "", "openai":
			log.Printf("LLM: OpenAI 协议 %s 模型=%s 请求预算=%ds", cfg.LLM.BaseURL, cfg.LLM.Model, cfg.LLM.RequestTimeoutSec)
			client = llm.NewOpenAIWithOptions(cfg.LLM.BaseURL, cfg.LLM.APIKey, llmOpts)
		default:
			log.Fatalf("未知 LLM 协议: %s（支持 openai / anthropic）", protocol)
		}
	}

	guard := struct {
		Forbidden, HighRisk, MedRisk, ReadOnly, Sensitive []string
	}{cfg.Guard.Forbidden, cfg.Guard.HighRisk, cfg.Guard.MedRisk, cfg.Guard.ReadOnly, cfg.Guard.Sensitive}
	exec, err := tools.NewExecutor(cfg.DataDir, cfg.Engine.CommandTimeoutSec, cfg.Engine.MaxOutputBytes, guard)
	if err != nil {
		log.Fatalf("初始化执行器: %v", err)
	}
	// v2.6：同步/后台命令硬上限；v3.2.0 补 run_async 默认超时；v3.4.0 接线并发闸与屏障超时（原死配置）
	exec.SetCaps(cfg.Engine.CmdHardCapSec, cfg.Engine.AsyncHardCapSec, cfg.Engine.AsyncTimeoutSec)
	exec.SetConcurrency(cfg.Engine.MaxConcurrentExec)
	exec.SetBatchConcurrency(cfg.Engine.BatchConcurrency) // v8.2.0 E6：批任务并发闸（默认 8）
	exec.SetSensitiveNormalized(config.FlagOrDefault(cfg.Guard.SensitiveNormalized, true)) // v8.2.0 R2 回退开关（v8.3.1 核对轮：接线丢失恢复）
	exec.SetOutputLimiter(config.FlagOrDefault(cfg.Engine.OutputLimiter, true))            // v8.2.0 E3 回退开关（同）
	exec.SetIdleTimeout(cfg.Engine.CommandIdleTimeoutSec) // v4.6 K7：同步命令空闲护栏（默认 120s，-1 禁用）

	bus := events.NewBus()
	ap := engine.NewApprover(st, bus, cfg.AutoApprove)
	ap.SetWaitTimeout(cfg.Engine.BarrierTimeoutSec) // v3.4.0：人工审批/提问屏障超时（默认 1800，配置可覆盖）
	// v8.2.0 R1（三视角审计）：审批裁决与护栏特征库同源——cfg.Guard 经 applyDefaults 后
	// 即生效清单（空=默认库），FORBIDDEN/HighRisk 正则在 engine 档自动批准前统一前置匹配
	if config.FlagOrDefault(cfg.Guard.EngineHardDenyUnified, true) { // v8.2.0 R1 回退开关（v8.3.1 核对轮：接线丢失恢复）
		ap.SetGuardPatterns(cfg.Guard.Forbidden, cfg.Guard.HighRisk)
	}
	// v7.1.0：engine 审批档 L2 裁决配额（config.autonomy.engine_l2_*，默认 20/10min、200/项目）
	ap.SetEngineQuota(cfg.Autonomy.EngineL2Per10Min, cfg.Autonomy.EngineL2Total)
	// v6.1.0（S1 修复方案㉑）：资源目录由 config.paths 定位（相对路径以 config 文件所在目录
	// 为基准；空值=默认相对路径兼容旧部署）——启动时存在性检查 fail-fast，防止带病加载过期提示词。
	headsDir := engine.ResolveResourceDir(*cfgPath, cfg.Paths.HeadsDir, "heads")
	promptsDir := engine.ResolveResourceDir(*cfgPath, cfg.Paths.PromptsDir, "prompts")
	skillsDir := engine.ResolveResourceDir(*cfgPath, cfg.Paths.SkillsDir, "skills")
	for _, d := range map[string]string{"heads": headsDir, "prompts": promptsDir, "skills": skillsDir} {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			log.Fatalf("资源目录不存在或不可读（%s=%s）——检查 config.paths 配置或恢复默认目录布局", d, d)
		}
	}
	log.Printf("资源目录: heads=%s prompts=%s skills=%s", headsDir, promptsDir, skillsDir)
	orch, err := engine.NewOrchestrator(cfg, st, client, exec, ap, bus, headsDir, promptsDir, skillsDir)
	if err != nil {
		log.Fatalf("初始化编排器: %v", err)
	}
	// v9.6.0（方案 V1.0 P0-04 R3）：容器级沙箱装配——生产模式（sandbox_required）必须
	// 就绪，否则 SBX-07 自检拒绝启动项目；开发模式缺省不装配（LocalExecutor 渐进迁移）。
	if cfg.Engine.SandboxRequired {
		runner := engine.NewDockerSandboxRunnerWithHostRoot(cfg.DataDir,
			cfg.Engine.SandboxHostWorkspaceRoot, cfg.Engine.SandboxImage, cfg.Engine.SandboxNetwork)
		runner.ToolsVolume = cfg.Engine.SandboxToolsVolume
		runner.InstallNetwork = cfg.Engine.SandboxInstallNetwork
		orch.SetSandboxRunner(runner)
		// v10.0.2（P0-03）：启动期 daemon 健康检查——失败必须明确报告原因（fail-closed
		// 在项目启动时强制拒绝；此处提前暴露连接问题避免首个任务才失败）。
		if err := engine.DockerDaemonHealthCheckPublic(); err != nil {
			log.Printf("⚠ 沙箱 Docker daemon 健康检查失败：%v——生产模式项目启动将被拒绝（SBX-07 fail-closed）；"+
				"请配置 DOCKER_HOST 或挂载 docker.sock（风险与边界见 docs/DEPLOY-v10.0.1.md）", err)
		} else {
			log.Printf("容器级沙箱已装配（image=%s network=%s host_root=%s）daemon 连接正常",
				cfg.Engine.SandboxImage, cfg.Engine.SandboxNetwork, cfg.Engine.SandboxHostWorkspaceRoot)
		}
	} else if cfg.Engine.SandboxHostWorkspaceRoot != "" || cfg.Engine.SandboxImage != "" {
		log.Printf("开发模式：sandbox_required=false——命令经 LocalExecutor 在主容器内执行（非沙箱隔离，生产部署必须显式开启 sandbox_required）")
	}
	if err != nil {
		log.Fatalf("初始化编排器: %v", err)
	}

	// v8.3.4（ContextSlim 集成）：cslim CLI 路径探测——PATH 中可用时启用工具感知语义压缩
	// BUG-V101-001 修复（v10.1.0 全流程验证）：此前本段被包在上面的 if err != nil 分支内
	// （其首语句 log.Fatalf 即退出），成为不可达死代码——cslim 已安装但压缩恒不生效。
	// 现移出分支：编排器初始化成功后无条件探测（cslim 缺失时 fail-open，行为不变）。
	if cslimBin := findCslimBin(); cslimBin != "" {
		orch.SetCslimPath(cslimBin)
		log.Printf("[engine] cslim 工具感知压缩已启用: %s", cslimBin)
	}

	cryptKey, err := crypto.LoadOrCreateKey(filepath.Join(cfg.DataDir, "secret.key"))
	if err != nil {
		log.Fatalf("初始化加密密钥: %v", err)
	}

	// 启动恢复已保存的设置（多模型 / 测绘 Key 环境注入 / 单价）
	if raw, ok := st.GetSetting("pricing"); ok {
		var pr struct {
			In, Out float64
		}
		if json.Unmarshal(raw, &pr) == nil {
			cfg.PricePer1MInput, cfg.PricePer1MOutput = pr.In, pr.Out
		}
	}
	if raw, ok := st.GetSetting("models"); ok && len(raw) > 4 {
		var ms []struct {
			ID        string `json:"id"`
			Label     string `json:"label"`
			Protocol  string `json:"protocol"`
			BaseURL   string `json:"base_url"`
			Model     string `json:"model"`
			APIKeyEnc string `json:"api_key_enc"`
		}
		if json.Unmarshal(raw, &ms) == nil && len(ms) > 0 {
			clients := map[string]llm.Client{}
			names := map[string]string{}
			for _, m := range ms {
				key, _ := crypto.Decrypt(cryptKey, m.APIKeyEnc)
				if strings.EqualFold(m.Protocol, "anthropic") {
					clients[m.ID] = llm.NewAnthropic(m.BaseURL, key)
				} else {
					clients[m.ID] = llm.NewOpenAI(m.BaseURL, key)
				}
				names[m.ID] = m.Model
			}
			def := ""
			if d, ok := st.GetSetting("default_model"); ok {
				def = string(d)
			}
			orch.SetModels(clients, names, def)
			log.Printf("已恢复多模型配置: %d 个，默认=%s", len(ms), def)
		}
	} else if raw, ok := st.GetSetting("llm"); ok {
		// 旧版单模型设置迁移为默认模型
		var ls struct {
			Protocol  string `json:"protocol"`
			BaseURL   string `json:"base_url"`
			Model     string `json:"model"`
			APIKeyEnc string `json:"api_key_enc"`
		}
		if json.Unmarshal(raw, &ls) == nil && ls.BaseURL != "" {
			key, _ := crypto.Decrypt(cryptKey, ls.APIKeyEnc)
			var client llm.Client
			if strings.EqualFold(ls.Protocol, "anthropic") {
				client = llm.NewAnthropic(ls.BaseURL, key)
			} else {
				client = llm.NewOpenAI(ls.BaseURL, key)
			}
			orch.SetLLMClient(client)
			log.Printf("已恢复 LLM 设置(单模型): %s %s", ls.Protocol, ls.Model)
		}
	}
	if raw, ok := st.GetSetting("recon"); ok {
		var rs struct {
			ShodanKeyEnc string `json:"shodan_enc"`
			FofaEmail    string `json:"fofa_email"`
			FofaKeyEnc   string `json:"fofa_key_enc"`
			QuakeKeyEnc  string `json:"quake_enc"`
			ZoomEyeEnc   string `json:"zoomeye_enc"`
		}
		if json.Unmarshal(raw, &rs) == nil {
			env := map[string]string{}
			if k, e := crypto.Decrypt(cryptKey, rs.ShodanKeyEnc); e == nil && k != "" {
				env["SHODAN_API_KEY"] = k
			}
			if rs.FofaEmail != "" {
				env["FOFA_EMAIL"] = rs.FofaEmail
			}
			if k, e := crypto.Decrypt(cryptKey, rs.FofaKeyEnc); e == nil && k != "" {
				env["FOFA_KEY"] = k
			}
			if k, e := crypto.Decrypt(cryptKey, rs.QuakeKeyEnc); e == nil && k != "" {
				env["QUAKE_KEY"] = k
			}
			if k, e := crypto.Decrypt(cryptKey, rs.ZoomEyeEnc); e == nil && k != "" {
				env["ZOOMEYE_KEY"] = k
			}
			exec.SetExtraEnv(env)
			log.Printf("已恢复空间测绘 Key: %d 项", len(env))
		}
	}

	mux := http.NewServeMux()
	ws := web.New(orch, st, bus, cfg, cfg.WebDir, cryptKey)
	ws.Register(mux)

	// v2.3.4 启动恢复：进程重启会杀死在跑的流水线协程，DB 中遗留的 running 状态
	// 变成僵尸（实测：升级重建容器后项目永卡「运行中」且无任何活动）。启动时统一
	// 置为 paused 并留痕，用户可手动重跑断点续跑。
	if ps, err := st.ListProjects(); err == nil {
		n := 0
		var recovered []string
		for _, p := range ps {
			if p.Status != "running" {
				continue
			}
			p.Status = "paused"
			if p.CurrentStage == "" {
				for sid, st := range p.StageStates {
					if st != nil && st.Status == "running" {
						p.CurrentStage = sid
						break
					}
				}
			}
			if err := st.SaveProject(p); err != nil {
				// BUG-V101-007 修复（历史 BUG-CAND-24）：启动恢复落盘失败不再静默——
				// 该状态置位是断点续跑的依据，丢失会导致重启后任务状态与库不一致。
				log.Printf("启动恢复 SaveProject 失败 project=%s err=%v", p.ID, err)
			}
			orch.LogStartupRecovery(p)
			n++
			recovered = append(recovered, p.ID)
		}
		if n > 0 {
			log.Printf("启动恢复：%d 个因进程重启中断的项目已置为 paused（可在阶段流水线手动重跑续测）", n)
		}
		// v3.7.7 重启自愈：auto_resume（默认开）——延迟 30s（等 Web/WS 就绪），
		// 对仍处于 paused 的被中断项目自动断点续跑；部署/重启不再丢任务。
		if cfg.Engine.AutoResume != nil && *cfg.Engine.AutoResume && len(recovered) > 0 {
			go func(ids []string) {
				time.Sleep(30 * time.Second)
				for _, id := range ids {
					p, err := st.GetProject(id)
					if err != nil || p.Status != "paused" {
						continue // 期间已被人工处置/熔断则跳过
					}
					if err := orch.StartProject(id); err != nil {
						log.Printf("自动续跑失败 %s: %v", id, err)
						continue
					}
					log.Printf("已自动续跑 %s（auto_resume，断点续测）", id)
				}
			}(recovered)
		}
	}

	log.Printf("Web 认证：账号 %s + 验证码登录（API 直连令牌=%t）", cfg.AdminUser, cfg.AuthToken != "")
	log.Printf("九头鸟（鬼車）v%s 已就绪：http://%s", version.App, cfg.Listen) // BUG-002：修复 localhost 与 listen 无分隔拼接
	// v8.2.0 E8（三视角审计·工程 D2）：显式超时 + 全局 body 限制——零值 Server 无
	// ReadHeaderTimeout（Slowloris 可长期占住连接）；WS 在 Upgrade 后脱离超时语义不受影响。
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           ws.Middleware(ws.LimitBody(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// findCslimBin BUG-V101-001（v10.1.0 全流程验证）：cslim CLI 路径探测。
// 在 PATH 中逐目录查找可执行文件 cslim；缺失/仅目录时返回空（fail-open，
// receipts.go 对 cslimPath=="" 直接走原 TruncateSmart 路径，行为不变）。
func findCslimBin() string {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		cand := filepath.Join(dir, "cslim")
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}
