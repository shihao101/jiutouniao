// Package config 定义九头鸟引擎的全局配置。
package config

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
)

// Config 顶层配置，对应 config.json。
type Config struct {
	Listen   string         `json:"listen"`   // HTTP 监听地址，如 ":8787"（绑定全部网卡）
	DataDir  string         `json:"data_dir"` // 项目工作区根目录
	WebDir   string         `json:"web_dir"`  // 前端静态资源目录
	Paths    PathsConfig    `json:"paths"`    // v6.1.0（方案㉑）：引擎资源目录（heads/prompts/skills）——相对路径以 config 文件所在目录为基准解析
	LLM      LLMConfig      `json:"llm"`
	Engine   EngineConfig   `json:"engine"`
	Guard    GuardConfig    `json:"guard"`
	OOB      OOBConfig      `json:"oob"`      // v7.0.0：OOB 回连通道三模式（盲态类 D3 语义验证基础设施）
	Autonomy AutonomyConfig `json:"autonomy"` // v7.1.0：PAE 自主决策框架（提议-裁决-升维，无人工裁决点、全程留痕）

	// ---- 移植模块配置 ----
	AuthToken         string  `json:"auth_token"`          // API 直连令牌（脚本/CI 用；Web 走账号密码+验证码）
	AllowTokenQuery   bool    `json:"allow_token_query"`   // v8.2.0 R11：REST query 传 token 兼容开关（默认 false——token 进 URL 会落访问日志/代理日志/浏览器历史；/ws 握手不受此限）
	AdminUser         string  `json:"admin_user"`          // Web 登录账号
	AdminPassword     string  `json:"admin_password"`      // Web 登录密码
	AdminPasswordHash string  `json:"admin_password_hash"` // 可选：sha256("jiutouniao$v1:"+密码) 十六进制；设置后 admin_password 不参与校验（推荐，配置中不存明文口令）
	DebugCaptcha      bool    `json:"debug_captcha"`       // 调试：验证码回显明文（仅联调用，生产必须 false）
	HexStrikeURL      string  `json:"hexstrike_url"`       // hexstrike-ai HTTP 网关（如 http://127.0.0.1:9023），空=禁用工具桥
	MaxProjectTokens  int64   `json:"max_project_tokens"`  // 项目 token 预算上限（默认 55M=v7.6.0 C4；显式 -1=不限制），超限自动熔断
	PricePer1MInput   float64 `json:"price_per_1m_input"`  // 成本核算：输入价（$/1M tokens）
	PricePer1MOutput  float64 `json:"price_per_1m_output"` // 成本核算：输出价（$/1M tokens）
	AutoApprove       string  `json:"auto_approve"`        // 全局默认审批策略：engine（v7.1.0 默认——L1 自动批准，L2 由裁决器按存在性证明语义+配额确定性裁决）/manual（L1+ 全人工）/l1（仅 L0/L1 自动）/all（L1+L2 自动），项目可覆盖

	inlineSecrets bool `json:"-"` // v6.1.0（方案⑨）：Load 时记录「配置文件原文是否含明文凭据」（env 注入前的文件态）——迁移提示判定依据，不把 env 注入值误报为文件明文
}

// PathsConfig v6.1.0（S1 修复方案㉑）：引擎资源目录定位——空=默认相对路径（保持既有
// 「cwd 下 heads/prompts/skills」兼容）；相对路径以 config 文件所在目录为基准解析，
// 绝对路径直接使用。资源定位仅作部署解耦，不允许借路径配置关闭治理门。
type PathsConfig struct {
	HeadsDir   string `json:"heads_dir"`   // 阶段头目录（默认 heads）
	PromptsDir string `json:"prompts_dir"` // 宪法目录（默认 prompts）
	SkillsDir  string `json:"skills_dir"`  // 技能库目录（默认 skills）
}

// LLMConfig 模型接入：支持 OpenAI 协议（官方/中转站/本地推理）与 Anthropic 协议双栈。
type LLMConfig struct {
	Protocol    string  `json:"protocol"` // "openai"（默认）| "anthropic"
	BaseURL     string  `json:"base_url"` // OpenAI: …/v1；Anthropic: 网关根地址（自动拼 /v1/messages）
	APIKey      string  `json:"api_key"`
	Model       string  `json:"model"`
	Mock        bool    `json:"mock"` // true 时使用内置 Mock 客户端（无 Key 也可跑通全流程）
	Temperature float32 `json:"temperature"`
	MaxTokens   int     `json:"max_tokens"`

	// v6.0.1 P1（fix-plan 20261122）：LLM 请求时限与重试参数化。
	// 实证事故：原 900s 硬编码总超时下，网关静默 911s 时项目主循环冻结 15 分钟
	// （msgs=234 大上下文请求，两处阶段切换被延误）；该值此前既不可配置也无请求级
	// deadline 观测。默认 300s 显著低于旧硬编码值，大上下文项目可显式调高。
	RequestTimeoutSec int   `json:"request_timeout_sec"` // 单次 LLM 请求总预算秒数（默认 300；<=0 视为默认）
	MaxRetries        int   `json:"max_retries"`         // 可重试错误（网络/5xx/429/超时）的重试次数（默认 4，总尝试 5 次）
	RetryBaseSec      int   `json:"retry_base_sec"`      // 重试指数退避基值秒数（默认 2）
	RetryMaxSec       int   `json:"retry_max_sec"`       // 重试退避上限秒数（默认 20）
	ResponseMaxBytes  int64 `json:"response_max_bytes"`  // 响应体读取上限字节（默认 32MiB；防异常超大响应拖垮内存）

	// ---- v7.5.0 Token 成本总案（docs/优化方案_Token成本总案_通用实战能力无损_v7.4.5_20261125.md）----

	// E2 辅助调用模型分层：反思门/导师/作战参谋/压缩摘要器路由到独立模型档（默认空=与主模型
	// 同 client 不同模型名；再空=完全同主模型，零行为变化）。杂活用便宜档是 PentAGI 13 档 /
	// Codex reasoning-effort 分档的通行做法；能力由既有 fail-open + 确定性门兜底。
	AuxModel       string            `json:"aux_model"`      // 辅助调用模型名（空=与主模型完全一致）
	StageModels    map[string]string `json:"stage_models"`   // v7.7.0 P5 思考分档：阶段→模型注册表 id（如 {"s1":"fast","s2":"fast"}）——侦察/报告等机械阶段用快档；未配置或 id 不在注册表回退默认（s3/s4/s5 不建议配快档——深度推理是发现率来源）
	AuxMaxTokens   int               `json:"aux_max_tokens"` // 辅助调用输出上限（默认 4096——思考型模型需要 reasoning 预算，1024 下正文恒为空）
	AuxTemperature float32           `json:"aux_temperature"`

	// B1 前缀缓存标记（仅 Anthropic 协议路径）：system+末位工具定义加 cache_control:ephemeral。
	// 默认关闭——先经 cmd/probe1937 探测网关支持再开启；OpenAI 协议路径网关自动前缀缓存，
	// 无需开关（命中量经 usage.prompt_tokens_details 回传分账）。默认 nil=false。
	CacheEnabled *bool `json:"cache_enabled"`
}

// EngineConfig 执行循环与并发控制。
// v7.0.0 OOB 回连通道三模式（盲态类 D3 语义验证基础设施）：
// local=A 本机自建（A1 自托管 interactsh-server / A2 本地监听器）、public=B 公共 interactsh、
// custom=C 用户自设（interactsh|dnslog|webhook）。auto=回退链 A1→C→A2→B→盲态禁测。
// 所有模式只收回连记录（存在性证明口径），不投递破坏载荷——与 production_safe 零冲突。
type OOBConfig struct {
	Mode                   string          `json:"mode"`                      // auto|local|public|custom|off（默认 auto）
	Local                  OOBLocalConfig  `json:"local"`                     // A 本机自建
	Public                 OOBCustomConfig `json:"public"`                    // B 公共通道（Server=逗号分隔候选，自动健康序）
	Custom                 OOBCustomConfig `json:"custom"`                    // C 用户自设
	RequireChannelForBlind *bool           `json:"require_channel_for_blind"` // 盲态类前置门：无健康通道禁止派发盲态技能且 ruled_out 自动降级（默认 true）
	PollIntervalSec        int             `json:"poll_interval_sec"`         // 回连轮询间隔秒（默认 30；公共通道记录留存短，勿超 60）
}

// OOBLocalConfig A 本机自建：A1=自托管 interactsh-server（有公网入站+自有域时首选，
// 回连域名可伪装业务域、交互不出第三方）；A2=本地 HTTP/DNS 监听器（内网/靶场，目标可直连本机）。
type OOBLocalConfig struct {
	SubMode   string `json:"sub_mode"`         // auto|interactsh|listener（默认 auto：配置了 server_url 走 A1，否则 A2 监听器）
	ServerURL string `json:"server_url"`       // A1：自托管 interactsh-server URL（空=A2 本地监听器）
	Secret    string `json:"secret"`           // A1：server secret/token（可空）
	HTTPPort  int    `json:"listen_http_port"` // A2 本地 HTTP 回连监听端口（默认 8899）
	DNSPort   int    `json:"listen_dns_port"`  // A2 本地 DNS 回连监听端口（0=不启；需 root 且 53 常被占用）
}

// OOBCustomConfig B/C 共用：B（public）只填 Server 候选；C（custom）按 Kind 接线
// interactsh（自托管 server）/ dnslog（dnslog.cn 兼容 API）/ webhook（通用收集器，写 URL+读 API）。
type OOBCustomConfig struct {
	Server    string `json:"server"`     // B：公共 interactsh server 候选，逗号分隔（默认 oast.pro,oast.me,oast.live）
	Kind      string `json:"kind"`       // C：interactsh|dnslog|webhook
	ServerURL string `json:"server_url"` // C：通道服务地址
	Secret    string `json:"secret"`     // C：token/cookie/API key（可空）
}

// AutonomyConfig v7.1.0 PAE 自主决策框架（docs/优化方案_AI自主渗透能力增强_通用实战总案）：
// LLM 提议（propose）→ 引擎裁决（确定性规则集，原因码机读）→ 升维（同族拒 ×3 上移抽象层）→
// 保守降级（落 VT 继续推进），全程零人工裁决点；账本落 bbolt autonomy 桶，Web「自主决策」页
// 与 S8《自主决策复盘》章事后可见。治理九门与 execution profile 的确定性拦截一项不放宽——
// 本框架只改变「谁来触发裁决」，不改变「什么被允许」。
type AutonomyConfig struct {
	Enabled *bool `json:"enabled"` // 总开关（默认 true——用户决策 v7.1.0：全项目默认具备自主性；显式 false 才整体关闭）

	LoopbackCapMax           int `json:"loopback_cap_max"`            // 动态回环上限（默认 8；替代固定 3——聚焦回环成本降一个量级后放宽）
	ProposalsPerStage        int `json:"proposals_per_stage"`         // 每阶段提议总数上限（默认 6，防提议风暴挤占轮次）
	MutationCampaignPerStage int `json:"mutation_campaign_per_stage"` // 每阶段 WAF 变异攻坚提议上限（默认 3）
	DepthUnitRoundCap        int `json:"depth_unit_round_cap"`        // 单覆盖单元深化轮次硬顶（默认 8，防单点黑洞）
	ExplorerConcurrent       int `json:"explorer_concurrent"`         // 探索代理同时在途上限（默认 1）
	LateralEdgesPerStage     int `json:"lateral_edges_per_stage"`     // 每阶段横向边提议上限（默认 5）
	BudgetTransfersPerProj   int `json:"budget_transfers_per_proj"`   // 项目级预算转移提议上限（默认 2）
	EngineL2Per10Min         int `json:"engine_l2_per_10min"`         // engine 审批档：L2 裁决滑动窗口配额（默认 20 次/10 分钟）
	EngineL2Total            int `json:"engine_l2_total"`             // engine 审批档：项目 L2 裁决总配额（默认 200）

	Shadow *bool `json:"shadow"` // shadow 灰度（默认 false=active）：true 时提议/裁决照跑照记账，但不改变执行路径——审计对照「引擎会怎么裁 vs 实际发生了什么」
}

// IsEnabled 默认开启（nil=true，显式 false 才关闭——与 guard 三态开关同约定）。
func (a AutonomyConfig) IsEnabled() bool { return a.Enabled == nil || *a.Enabled }

// ShadowMode 默认 active（nil=false）；shadow=true 时裁决只记账不改变执行路径。
func (a AutonomyConfig) ShadowMode() bool { return a.Shadow != nil && *a.Shadow }

type EngineConfig struct {
	MaxStageIterations int `json:"max_stage_iterations"` // 每阶段 Agent 循环上限（预算封顶）
	MaxConcurrentExec  int `json:"max_concurrent_exec"`  // 每项目并发命令执行上限
	// v8.2.0 E6：批任务并发闸（run_batch 单批同时运行上限，默认 8；0/缺省=默认）
	BatchConcurrency int `json:"batch_concurrency"`
	// v8.2.0 回退开关（三态 *bool：nil=默认 active）
	ReplayMtime       *bool `json:"replay_mtime"`        // S8：read_file 回放键 mtime 绑定
	ReceiptStructured *bool `json:"receipt_structured"` // v8.3.0 C3：nuclei/httpx 回执结构化摘要（fail-open）
	ReceiptCslim      *bool `json:"receipt_cslim"`      // v8.3.4：cslim 工具感知语义压缩（anomaly 100% 保留离群点；fail-open）
	OutputLimiter     *bool `json:"output_limiter"`      // E3：同步命令输出限流
	CommandTimeoutSec int   `json:"command_timeout_sec"` // 单条命令默认超时
	MaxOutputBytes    int   `json:"max_output_bytes"`    // 命令输出截断阈值
	ChatToolRounds    int   `json:"chat_tool_rounds"`    // 对话指挥室单次回复的内部工具轮次上限（默认 24）

	// v2.6 速度纪律引擎保证
	CmdHardCapSec        int   `json:"cmd_hard_cap_sec"`       // 同步命令硬上限秒数（默认 1800=30min）；超出被钳制，长任务应走 run_async
	AsyncHardCapSec      int   `json:"async_hard_cap_sec"`     // 后台任务硬上限秒数（默认 7200=2h）
	ParallelToolDispatch *bool `json:"parallel_tool_dispatch"` // 同一轮多个可并行工具并发执行（默认 true；显式 false 恢复严格串行）
	// v3.2.0 修复：run_async 未传 timeout 时曾回退到同步 command_timeout_sec（300s），
	// 后台深扫 5 分钟即被杀，与工具文档「默认 3600」相悖；现取独立默认值。
	AsyncTimeoutSec int `json:"async_timeout_sec"` // run_async 未显式传 timeout 时的默认超时（默认 3600=1h）

	// v3.3.0 输出治理：溢出落盘阈值 + 消息链窗口预算（确定性压缩，零额外 LLM 调用）
	SpillBytes          int `json:"spill_bytes"`           // 工具输出超此字节数溢出落盘 .tool-output/（默认 16384；0=禁用）
	ContextBudgetTokens int `json:"context_budget_tokens"` // 阶段消息链估算 token 预算（默认 100000，超限压缩最旧中段）
	ContextKeepRecent   int `json:"context_keep_recent"`   // 压缩时保护的最近消息条数（默认 10）

	// v3.4.0 韧性：人工屏障超时（审批与向人提问共用）——实证 manual 策略下
	// 单个未读工单曾让流水线空等 115 分钟且无 wall-clock 预算
	BarrierTimeoutSec int `json:"barrier_timeout_sec"` // 人工审批/提问等待上限秒数（默认 1800=30min；<=0 视为默认）

	// v3.6.0 阶段内并行扇出（受控子代理）
	MaxSubagents      int `json:"max_subagents"`       // 每项目并发子代理上限（默认 3；0=禁用扇出）
	MaxSubagentRounds int `json:"max_subagent_rounds"` // 单个子代理轮次预算（默认 12，硬上限 30）

	// v4.4 多目标轮次自适应（方向二B）：s1/s2/s3/s4/s5/s6/s8 阶段预算 = base + (目标数-1)*PerTargetRounds，封顶 3×base（v6.1.0 方案⑤ s1 纳入、v6.3.0 S3-② s3 纳入、v6.7.0 S6-⑩ s6 纳入、v6.9.0 S8-④ s8 纳入——多目标报告按目标组织，分组合并工作量随目标数线性增长；s7 不入选：收尾按条目不按目标）
	PerTargetRounds int `json:"per_target_rounds"` // 每增 1 个目标追加的轮次（默认 10；<=0 视为默认）

	// v7.6.0（B2③ 用户决策②）：预算耗尽自动收割-续跑——首耗尽不暂停，收割在途产出后
	// 以同额增量预算自动续跑一次（依赖异步作业落盘防重复）；第二次耗尽仍走 pause。
	BudgetAutoResume *bool `json:"budget_auto_resume"` // 默认 true；显式 false 恢复「首耗尽即 pause」旧行为

	// v7.6.0（B8 残余协同 SLA）：提问屏障独立档位（默认 600=10 分钟，与审批 30 分钟分离）——
	// 实证人工响应 6.7s~197s 极快、唯一挂起事故是读码类等待（实测报告 §B8）；残余提问
	// （副作用授权/异常上报）10 分钟未答即按移交指引降级，不再占 30 分钟审批档。
	AskBarrierTimeoutSec int `json:"ask_barrier_timeout_sec"`

	// v7.6.0（C1 集中式压缩）：压缩触发仍按 ContextBudgetTokens，但裁剪目标降至该百分比
	//（默认 70）——单次加深裁剪、减少触发频次 = 减少 cache_reset 次数（实测压缩存根就地
	// 改写历史曾致 3.5M 全价重发，实测报告 §C1）。
	CompactionTargetPct int      `json:"compaction_target_pct"`
	ConvergenceRounds   int      `json:"convergence_rounds"`    // v7.7.0 P1 收敛驱动收口：连续 N 轮无新增确证产出即注入收敛信号（默认 3；0=关闭）
	ResumeGrantPct      int      `json:"resume_grant_pct"`
	// v9.4.0（方案 V1.0 P0-04 SBX-07）：生产模式任务级隔离强制——true 时 SandboxRunner 未装配
	// 则拒绝启动项目（开发模式缺省 false，LocalExecutor 渐进迁移）。
	SandboxRequired bool `json:"sandbox_required"`
	// v9.6.0（方案 V1.0 P0-04 R3）：容器级沙箱参数——任务镜像复用主镜像（工具同树）、
	// 网络模式默认 none（fail-closed，按任务声明放通需显式配置）。
	SandboxImage   string `json:"sandbox_image"`
	SandboxNetwork string `json:"sandbox_network"`
	// v10.0.2（P0-03）：宿主可见工作区根路径——应用容器内 DataDir 与宿主 Docker Daemon
	// 视角的路径映射（容器挂载 ./projects:/app/projects 时宿主侧为 ./projects 绝对路径）。
	// 空=与 DataDir 同路径（仅 daemon 在同一文件系统命名空间时正确，如 DinD）。
	SandboxHostWorkspaceRoot string `json:"sandbox_host_workspace_root"`
	// v10.0.2（P0-04）：持久工具卷（命名卷）——install_tool 经一次性 root 容器写入卷，
	// 任务容器只读挂载（非 root 任务容器不承担安装职责，安装结果跨任务持久可用）。
	SandboxToolsVolume   string `json:"sandbox_tools_volume"`
	SandboxInstallNetwork string `json:"sandbox_install_network"`
	ProbeTiering        *bool    `json:"probe_tiering"`         // v7.7.1 红队模式：低产出合规类（基线类）一轮探针后深化不再计产出（收敛 idle 累积→预算让渡高价值族；默认 true；false=合规模式，行为与旧版一致）
	BaselineTierClasses []string `json:"baseline_tier_classes"` // v7.7.1 基线类清单（vuln_class/endpoint 子串匹配；默认 C-24 TLS/邮件安全 + C-25 安全头——实测 no_issue_found 大头、产出全低危）

	// v5.5.0 能力修复（docs/repair-plan-capability-20261118.md 方案 D/E）：
	BudgetExhaustedPolicy string `json:"budget_exhausted_policy"` // 阶段预算耗尽策略：pause（默认，阶段置 paused+项目暂停，可提升预算/手动重跑续跑；不再把未完成阶段装作 done）/auto_close（v4.9 旧行为：代收口 done+quality-pending，流水线继续）
	LoopbackMaxRuns       int    `json:"loopback_max_runs"`       // 单项目自动回环补跑上限（默认 3；超额的 loopback 请求显式拒绝并留痕，不再"置 pending 却不排队"成死角）

	// v4.6 K7 命令空闲护栏：同步命令连续 N 秒无输出 → 终止进程组（实测 searchsploit 更新
	// 网络挂死烧掉 91 分钟窗口）。<=0 视为默认 120；显式 -1 禁用。长静默任务应走 run_async。
	CommandIdleTimeoutSec int `json:"command_idle_timeout_sec"`

	// v4.8 W5 行为预算器：批量动作配额与冷却（完全静默冷却协议）——防批量空转浪费轮次
	// 并触发目标封锁（arjun/httpx 类教训的引擎级兜底）。<=0 视为默认。
	BatchQuotaPer10Min int `json:"batch_quota_per_10min"` // 每 10 分钟批量动作上限（默认 12）
	ChannelPool        []string `json:"channel_pool"`      // v8.4.0 方案v2 §3.1：备用出口池（主出口外的换道序列；与数据目录 exit-pool.json 合并注入上下文）
	BatchCooldownMin   int `json:"batch_cooldown_min"`    // 超限冷却时长分钟（默认 5）

	// v4.6 T3/H：ROE Profile 路径（治理参数化，§3）——引擎加载校验并把运行时含义注入上下文包；
	// 非法即启动失败（fail-fast）。空=未启用（默认护栏口径）。
	ROEProfilePath string `json:"roe_profile_path"`

	// v5.3.1/v8.0.0：Execution Profile 声明文件路径——执行档（production_safe/redteam）的
	// 单一事实源，引擎逐动作强制校验。空=默认 policies/execution-profiles.yaml；
	// 缺失或非法即启动失败（fail-fast，与 ROE Profile 同口径）。
	ExecutionProfilesPath string `json:"execution_profiles_path"`

	// v3.7.7 重启自愈：引擎重启后对被中断（paused）的项目自动断点续跑
	AutoResume *bool `json:"auto_resume"` // 默认 true；显式 false 关闭（启动恢复后仍需人工续跑）

	// ---- v7.5.0 Token 成本总案引擎侧开关（全部可回退；默认值 = 能力红线优先）----

	// A3 零 usage 估算兜底：网关不回传 usage 时按消息链估算入账（estimated 标记），
	// 熔断护栏不再被「免费搭车」绕过。默认 true；显式 false 回退旧口径。
	UsageEstimateFallback *bool `json:"usage_estimate_fallback"`

	// B2 工具面双模：trimmed（默认，现行——S1 隐藏 14 个执行类工具）| stable（47 工具恒定
	// 下发吃前缀缓存，S1 越界调用由既有 s1ActionGate 治理链拒绝——Manus「mask 不 remove」）。
	ToolMaskMode string `json:"tool_mask_mode"`

	// C1 技能索引分阶注入：full（默认——全量技能索引常驻，现行口径）| staged（≤30 行
	// 阶段相关技能提示 + load_skill query 检索；低置信度自动回退全量）。默认 full：
	// 启用前须过 eval 盲挖指标回归（方案核对结论 C1 单独灰度条款）。
	SkillIndexMode string `json:"skill_index_mode"`

	// C2 read_file 溢出治理：>16KB 走 .tool-output/ 落盘 + 头尾截断 + 分段指针（与 run_command
	// 同一口径，堵 200KB 直入消息链通道——S8 十倍离群的机制性根因）。默认 true。
	ReadFileSpill *bool `json:"read_file_spill"`

	// C3 上下文包无上限块设顶（完整内容仍在文件/库内，可 read_file/search_memory 取回）
	PackSummaryCap  int `json:"pack_summary_cap"`  // 既往阶段 Summary 上限字符（0/缺省=默认 800；负数=不设顶回旧口径）
	PackCoverageCap int `json:"pack_coverage_cap"` // 覆盖明细 vulnerable/needs_follow_up 上限条数（默认 30）
	PackSubtaskCap  int `json:"pack_subtask_cap"`  // 子任务计划上限条数（默认 25）
	SprintVTCap     int `json:"sprint_vt_cap"`     // 冲刺消息 VT 枚举上限条数（默认 15，与上下文包 VT 块同口径）

	// C6 上下文包预算模式：legacy（默认，包在压缩保护段外不设顶）| strict（包超阈值时
	// 低优先级块——时间线/候选/审批/教训——参与压缩，治理口径/ROE/移交块永保）。
	PackBudgetMode  string `json:"pack_budget_mode"`
	PackStrictBytes int    `json:"pack_strict_bytes"` // strict 触发阈值字节（默认 61440=60KB）

	// D1 子代理精简模式：true 时子代理 system 不复制完整阶段头正文、上下文包换派发切片
	// （宪法/守则/ROE 红线不减）。默认 false（完整复制，现行口径）——启用前须 eval 回归。
	SubagentLite *bool `json:"subagent_lite"`

	// D4 重复调用拦截回放：同工具+同参数（逐字节）第 3 次调用直接回放上次结果（零 LLM 轮次），
	// 豁免清单=循环检测豁免 + 交互式非幂等工具（shell_*/browser_*/oob_*/run_async/流程类）。
	// 默认 true；显式 false 回退旧口径（重复调用照常执行）。
	ReplayIntercept *bool `json:"replay_intercept"`

	// E1 混合压缩：窗口压缩存根化后在链尾前插入一段 ≤8KB 结构化历史摘要（aux 模型生成，
	// sha256 LRU 去重，receipt 指针机制保留）——治纯存根丢中段语义诱发的重复检索。
	// 默认 false（纯确定性存根，现行口径）——启用增加少量摘要调用，建议 aux_model 配便宜档。
	HybridCompaction *bool `json:"hybrid_compaction"`
}

// ParallelDispatch 同一轮工具是否并发执行（nil=默认并发）。
func (e EngineConfig) ParallelDispatch() bool {
	return e.ParallelToolDispatch == nil || *e.ParallelToolDispatch
}

// GuardConfig 护栏：风险分级正则与禁令（对应流程图「审批矩阵」「破坏性操作禁令」）。
type GuardConfig struct {
	Forbidden      []string `json:"forbidden"`       // 默认禁止（匹配即拒绝执行）
	HighRisk       []string `json:"high_risk"`       // L2：必须人工批准
	MedRisk        []string `json:"med_risk"`        // L1：写操作，需人工批准
	ReadOnly       []string `json:"read_only"`       // L0：可自动执行的只读命令前缀（v3.2.0 起为段首词锚定语义）
	Sensitive      []string `json:"sensitive"`       // v3.2.0：敏感面特征（命中即从 L0 降级为 L1，防引擎自身密钥/凭据被只读白名单读出）
	ScopeAllowlist []string `json:"scope_allowlist"` // v5.2.0：strict_scope 范围校验的良性外部白名单扩充

	// v6.1.0（S1 修复方案）：治理硬门开关（三态 *bool：nil 经 applyDefaults 归一为 true，
	// 显式 false 才回退——回滚是事故手段，须记录配置变更与重启时间，缺字段不允许静默关闭）。
	EnforceAuthorization        *bool `json:"enforce_authorization"`           // ①授权硬门：创建/启动/命令三级拒绝未授权项目
	BlockShadowAssets           *bool `json:"block_shadow_assets"`             // ②影子资产门：shadow_pending/unknown 资产在任何通道拦截测试流量
	EnforceAssetScope           *bool `json:"enforce_asset_scope"`             // ㉒/②资产范围门：strict_scope 资产 allowlist 只收有依据的 in_scope
	EnforceS1L0                 *bool `json:"enforce_s1_l0"`                   // ③S1 阶段门：仅被动查询，目标侧探测一律拒绝
	EnforceS1Closure            *bool `json:"enforce_s1_closure"`              // ④/⑤S1 确定性收口门：四件套+逐目标对账
	EnforceS2Closure            *bool `json:"enforce_s2_closure"`              // v6.2.0 S2-①S2 确定性收口门：攻击面地图/拓扑重建+checklist 可解析+多目标逐目标归宿
	EnforceBatchScope           *bool `json:"enforce_batch_scope"`             // v6.2.0 S2-②批量通道范围门：run_batch 逐目标与工作区 -l 清单过影子资产/范围校验
	EnforceS3Closure            *bool `json:"enforce_s3_closure"`              // v6.3.0 S3-①S3 确定性收口门：威胁模型/测试计划存在性+上游承接留痕+判定表证据指针核存
	EnforceTargetClassMatrix    *bool `json:"enforce_target_class_matrix"`     // v6.3.0 S3-②判定表目标列复合键：多目标 (类×目标) 覆盖完备+执行卡口径统一（false 回退单目标旧口径）
	EnforcePlanHandover         *bool `json:"enforce_plan_handover"`           // v6.3.0 S3-④T-xx 计划承接门：s3-测试计划条目在 S4 收口前须显式归宿
	EnforceEndpointMatrix       *bool `json:"enforce_endpoint_matrix"`         // v6.3.0 S3-⑤端点表↔覆盖矩阵运行时门：diffed/total+total=N 一致性（原 eval 离线门上移）
	EnforceS5V3Handover         *bool `json:"enforce_s5_v3_handover"`          // v6.4.0 S4-⑤⑥S4 移交承接门：S4 V3 清单+browser-auth 路线移交项在 S5 收口前须有承接留痕（承接反蒸发机械对账）
	EnforceTHBackfill           *bool `json:"enforce_th_backfill"`             // v6.4.0 S4-⑦威胁清单回填对账门：S4 交付物须有《威胁清单回填记录》小节+extends/replaces 引用真实 TH 编号
	EnforceS3EndpointTable      *bool `json:"enforce_s3_endpoint_table"`       // v6.4.0 S4-②端点表生产端契约：S3 收口时端点表存在或计划含「未产出端点表」声明
	EnforceS5TargetRecon        *bool `json:"enforce_s5_target_recon"`         // v6.4.0 S4-⑨S5 逐目标对账门：多目标项目 S5 收口时 targetCoverageRecon（与 S4 批次6 同口径）
	EnforceSpecTargetRecon      *bool `json:"enforce_spec_target_recon"`       // v6.6.0 SP-①专项逐目标对账门：多目标项目 specA/specB1/specB2 收口时 targetCoverageRecon（与 S4-9/S5 同口径，语料=本专项覆盖 notes+交付物）
	EnforceS6TargetRecon        *bool `json:"enforce_s6_target_recon"`         // v6.7.0 S6-④s6 逐目标对账门：多目标项目 S6 收口时 targetCoverageRecon（与 S4-9/S5 同口径，语料=s6 覆盖 notes+交付物排除 s4-/s5- 上游分组产物）
	EnforceS6Deliverables       *bool `json:"enforce_s6_deliverables"`         // v6.7.0 S6-⑥s6 命名交付物条件核验：有立足点信号的项目收口要求权限矩阵+横向路径图或 N/A 声明（无立足点零要求）
	EnforceS7StrictFollowUpPool *bool `json:"enforce_s7_strict_followup_pool"` // v6.8.0 S7-①G3 待续清单回灌门 strict pool：处置池=s7- 前缀交付物∪s7 开工后新增/修改文件∪report.md（false 回退 deliverables 全目录旧池口径——上游交付物端点关键词不再天然满足处置对账）
	EnforceS8FindingReportRecon *bool `json:"enforce_s8_finding_report_recon"` // v6.9.0 S8-③反向对账门：逐条 findings 的归一化标题前缀或 F- 编号须在 report.md 有归宿留痕（R- 条目/待验证小节/定级表映射并入 R-xx）——报告↔findings 1:1 的另一半（正向门 R≤findings 只拦多记，本门拦漏报；false 回退旧口径仅正向门）
	EnforceRefutationCheck      *bool `json:"enforce_refutation_check"`      // v9.0.0（方案 §13 v9.0）：反证门——高危确证零反证检查确定性拒绝（替代解释未排除不得确证）
	EnforceClaimsReverify       *bool `json:"enforce_claims_reverify"`       // v9.0.0（方案 §13 v9.0 Evidence 校验）：s8 收口期确证发现 claims 判据串复验——证据文件缺失或判据漂移即拦截（防登记后证据变更导致确证悬空）
	EnforceIdentityMatrix       *bool `json:"enforce_identity_matrix"`       // v8.9.0（方案 §6.2/P2-02）：灰盒身份矩阵缺口门——≥2 有效认证类身份而覆盖零身份维即拦截（匿名/单身份项目不受影响）
	EnforceS8KeyFigureRecon     *bool `json:"enforce_s8_key_figure_recon"`     // v8.8.0 P0-06（方案 §14.1）：报告关键数字对账门——报告显式声明的端点/矩阵单元/发现/证据文件/时间线/资产数与引擎统计（keyFigures）逐标签比对，漂移即拦截并给权威值（无标签不虚构要求）
	EnforceSpecClosure          *bool `json:"enforce_spec_closure"`            // v6.6.0 SP-②专项确定性收口门：前置契约登记+点名交付物+条目三态清单存在性（豁免：无适用资产走前提不成立路径）
	EnforceROERuntime           *bool `json:"enforce_roe_runtime"`             // ⑧ROE 运行时门：时间窗/连接预算/冷却（rotation 未接入时标注 unenforced）
	RequireS1ROEAck             *bool `json:"require_s1_roe_ack"`              // ⑩ROE 红线确认门：确认前任何命令通道拒绝
	ScopeSubdomainInherit       *bool `json:"scope_subdomain_inherit"`         // v8.4.0 方案v2 §2.8 根域授权继承：授权条目中的裸根域自动覆盖其子域（默认 true；false 回退精确匹配旧口径）。继承根=目标行+in_scope 资产，IP/通配/影子资产不参与
	EnforceL0FleetBaseline      *bool `json:"enforce_l0_fleet_baseline"`       // v8.4.0 方案v2 §4.1 L0 舰队基线门：tested 主机×五探针族（bundle/sourcemap、敏感路径簇、管理面、安全头、方法位）强制留痕——缺留痕不得标记 tested
	EnforceTerminalDepthStates  *bool `json:"enforce_terminal_depth_states"`   // v8.4.0 方案v2 §4.3 三态退出：覆盖台账「按需深化」类开放式承诺必须带复测卡/VT/deferred 归宿，开放式状态阻塞收口
	EnforceDeliverableLint      *bool `json:"enforce_deliverable_lint"`        // v8.4.0 方案v2 §2.2 交付物完成度门：deliverables/*.md 未回填占位符/待填标记拒收 + 引用 evidence 路径存在性核验
	EnforceTicketHardClosure    *bool `json:"enforce_ticket_hard_closure"`     // v8.4.0 方案v2 §2.4 工单硬闭环：approved L2 工单必须有使用痕迹或作废申报，缺一阻塞收口
	EnforceSiblingRecon         *bool `json:"enforce_sibling_recon"`           // v8.4.0 方案v2 §2.6 多项目交叉对账：同根域兄弟项目有 findings 而报告无交叉对账呈现 → 拦截
	EnforceSpecAA1Probe         *bool `json:"enforce_spec_a1_probe"`           // v8.4.0 方案v2 §4.4 specA A1 自动测绘门：范围内 AI 特征资产在场而 specA 零覆盖单元 → 拦截（测绘强制，豁免须附证据）
	EnforceRetestAssertion      *bool `json:"enforce_retest_assertion"`       // v8.4.0 方案v2 §4.5 复测卡断言脚本门：修复验证类 pending/deferred 复测卡必须附就绪断言脚本（poc/retest-*.sh）
	RequireS1OOBChannel         *bool `json:"require_s1_oob_channel"`          // ⑪OOB 条件收口门：项目要求 OOB 时核验 channel 产物
	LessonBehaviorPerTarget     *bool `json:"lesson_behavior_per_target"`      // ⑮教训行为类逐目标检索（false 恢复全局单值旧排序）
	AssetMetadataValidation     *bool `json:"asset_metadata_validation"`       // ⑳资产台账字段校验（APP/小程序/云账号按类型必填最小字段集）

	// v7.9.0（docs/优化方案_多目标全覆盖与反幻觉能力总案_v7.8.0_20261128.md）：
	// 多目标全覆盖 × 能力增强 × 反幻觉——实证某 21 目标多银行项目（2026-11）三层根因（纪律无门/能力未接线/数字手写）。
	EnforceCoverageGate        *bool `json:"enforce_coverage_gate"`        // G2 目标级全覆盖硬门：多目标项目 s4/s8 收口校验「目标×T0类」有单元或 blocker 码
	EnforceSubtaskArtifacts    *bool `json:"enforce_subtask_artifacts"`    // G4 子任务 finished 声明产物（artifacts 参数）存在性校验——ST-8CBE464926 状态与产物不一致实证
	EnforceIdentifierWhitelist *bool `json:"enforce_identifier_whitelist"` // H5 标识符白门：report.md 基域已授权但主机未登记（typo/未测绘）→ 拦截
	CoverageV54                *bool `json:"coverage_v54"`                 // G1 覆盖条目 category/targets 引擎写侧增强（category 按 vuln_class 白名单映射）
	ClassesV850                *bool `json:"coverage_classes_v850"`        // v8.5.0 G1/P0-4：classes 结构化类声明——T0 映射类必填+全量白名单校验（消灭 L2 关键字顶多类）
	DepthMatrixV850            *bool `json:"depth_matrix_v850"`
	// v8.7.0 阶段A 三道新门（docs/优化方案_提示词与技能库简化_三视角_v8.7.0 §一 G1）：
	ChannelSnapshotGate *bool `json:"channel_snapshot_gate"` // G1.2 通道快照门：channel_blocked 判定前须留快照或显式豁免
	BehaviorClassGate   *bool `json:"behavior_class_gate"`   // G1.3 行为类分型门：s1 交付物须含 behavior_class 判定行
	HandoverQuadGate    *bool `json:"handover_quad_gate"`    // G1.4 移交四元组门：s7 移交清单须含位置/指纹/清理命令/验证命令
	FanoutHint          *bool `json:"fanout_hint"`           // G1.6 并行扇出软提示：s4 固定节点零扇出提醒（不拦截）
	SkillPreload        *bool `json:"skill_preload"`        // R1 技能预载：s4 按目标特征预载 ≤8 技能正文            // v8.5.0 S3/S4：深度门槛矩阵+假设密度门——深度类 ruled_out 终态要求 depth≥类最低梯级且假设密度≥阈值
	SurfaceGateV850            *bool `json:"surface_gate_v850"`            // v8.5.0 G3/P2-10：surface 方法账收口门——多目标 s4/s8 校验 surface.json 五维枚举方法，缺失/缺维即拦截
	CellsV60                   *bool `json:"cells_v60"`                    // v8.5.0 G1/P1-6：格子账本读侧接线开关——s8 草稿 coverageCells 块与 update_coverage 回执格子前沿行（false=省略两处读侧输出）
	TdiV860                    *bool `json:"tdi_v860"`
	SplitBudgetV860            *bool `json:"split_budget_v860"`        // v8.6.0 S2/P1-6：阶段预算双池（探索≥40% 深化≤60%，false=单池）
	DynamicDepthCapV860        *bool `json:"dynamic_depth_cap_v860"`    // v8.6.0 S1/P1-10：TDI 驱动动态深化帽（false=固定 25% 帽+3 轮限额）                    // v8.6.0 G1/P0-5：TDI 难度指数接入 rerankSubtasks 与上下文包决策建议（false=纯覆盖状态打分）
	HostGateOrderedBuckets     *bool `json:"host_gate_ordered_buckets"`    // v8.5.0 G5 回退开关——false 恢复旧桶序与旧免测口径（channel_blocked 计入失败台账、窗口取 FirstSeen/LastSeen）
	ChannelEscalation          *bool `json:"channel_escalation"`           // S4 通道升级卡：channel_blocked/blocked_waf 单元首次登记即建换通道复测卡
	AssetFingerprintHook       *bool `json:"asset_fingerprint_hook"`       // S5/R4 资产指纹钩子：版本指纹→CVE 对照任务卡 + 无自述面目标→五轨任务卡
	S8EngineDrafts             *bool `json:"s8_engine_drafts"`             // R1/R2/R3 s8 引擎草稿：attack-graph.engine.md + 解锁项与扩权工单（台账投影，模型复核）

	// v8.2.0 三视角审计整改回退开关（三态 *bool：nil=默认 active；显式 false 才回退）：
	EngineHardDenyUnified *bool `json:"engine_harddeny_unified"` // R1：审批裁决与 FORBIDDEN/HighRisk 特征库同源（main 装配侧消费）
	SensitiveNormalized   *bool `json:"sensitive_normalized"`    // R2：敏感面判定 shell 词法归一
	CredExfilGuard        *bool `json:"cred_exfil_guard"`        // R6：凭据中介文件外带面封堵（scopeGate/stripDNS/嵌套替换扫描）
	WriteFileGate         *bool `json:"write_file_gate"`         // R7：write_file 通道执行档写禁则+审批
	ToolOutputIsolation   *bool `json:"tool_output_isolation"`   // R8：工具回执 untrusted 标签包裹（OOB 消毒不随此开关）
	RoeFullInjection      *bool `json:"roe_full_injection"`      // S2：ROE/授权范围全文注入
	LootMaskGuard         *bool `json:"loot_mask_guard"`         // S7：record_loot 掩码引擎校验
	EnforceFactEvidence   *bool `json:"enforce_fact_evidence"`   // v8.3.2 D6：黑板 confirmed 证据校验
	EnforceFindingEvidence *bool `json:"enforce_finding_evidence"` // v8.8.0 P0-05（方案 §14.1）：确证 Finding 证据硬校验——claims/poc/本阶段真实动作证据/evidence 文件引用至少一类，零证据确证拒绝
	EnforceS7Deliverables *bool `json:"enforce_s7_deliverables"` // v8.3.2 D4：s7 命名交付物存在性门
	EnforceUploadRegistry *bool `json:"enforce_upload_registry"` // v8.3.2 D3：s5 上传登记承接提示门

	// v8.1.0（docs/优化方案_主机覆盖对账门_可达即必测_v8.1.0_20261129.md）：
	// 可达即必测——主机级覆盖对账（某多目标项目 2026-11 实证：22 指纹机零处置/67 活机零测试转轮）。
	EnforceHostCoverageGate     *bool `json:"enforce_host_coverage_gate"`     // 主机覆盖对账门：s2/s4/s8 收口校验每台 in_scope 主机落七桶，alive_untested/unverified 拦截
	HostGateMinHosts            int   `json:"host_gate_min_hosts"`            // 门生效最小 in_scope 主机台数（默认 5；防小项目/测试夹具误触）
	HostReachabilityMinAttempts int   `json:"host_reachability_min_attempts"` // unreachable 免测最少跨时点探测失败台账条数（默认 2；不足降级 unverified）
}

// FlagOrDefault 三态布尔取值：nil=默认值；显式 false 才回退（v6.1.0 配置约定）。
func FlagOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// DefaultGuard 返回默认护栏特征库（Forbidden/HighRisk/MedRisk/ReadOnly/Sensitive）。
// 供测试与审计直接引用生产默认值，避免测试用迷你清单绕过真实规则。
func DefaultGuard() (forbidden, highRisk, medRisk, readOnly, sensitive []string) {
	return defaultForbidden, defaultHighRisk, defaultMedRisk, defaultReadOnly, defaultSensitive
}

// ApplyDefaultsForTest 供测试构造默认配置（Load 的零值路径）。
func (c *Config) ApplyDefaultsForTest() {
	if c.LLM.MaxTokens == 0 {
		c.LLM.MaxTokens = 1024
	}
	if c.Engine.MaxStageIterations == 0 {
		c.Engine.MaxStageIterations = 3
	}
	c.applyDefaults()
}

// Load 从 JSON 文件读取配置；环境变量可覆盖同名项（Docker 部署友好）。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	// v6.1.0（方案⑨）：在 applyEnv 之前记录文件态明文凭据存在性——env 注入的值不属于
	// "配置文件明文"，不得误报迁移提示。
	c.inlineSecrets = c.LLM.APIKey != "" || c.AuthToken != "" || c.AdminPassword != ""
	c.applyDefaults()
	c.applyEnv()
	if err := c.validateSecrets(); err != nil {
		return nil, err
	}
	return c, nil
}

// validateSecrets v6.1.0（S1 修复方案⑨）：启动前凭据存在性校验（fail-fast）。
// ①管理员凭据（密码或哈希）缺失 → 拒绝启动（公开默认口令不再回填）；
// ②配置文件仍存明文凭据 → 输出迁移提示（不含值，不回显原文）并继续——硬拒绝会破坏
// 已部署环境，明文风险由「移除默认回填 + README 迁移指引 + env 覆盖」渐进收敛。
func (c *Config) validateSecrets() error {
	if strings.TrimSpace(c.AdminPassword) == "" && strings.TrimSpace(c.AdminPasswordHash) == "" {
		return fmt.Errorf("管理员凭据未配置：请设置 ADMIN_PASSWORD_HASH（推荐，sha256(jiutouniao$v1:密码)）或 ADMIN_PASSWORD 环境变量后启动")
	}
	return nil
}

// HasInlineSecrets v6.1.0：配置**文件原文**是否含明文凭据（env 注入不算——供启动日志
// 迁移提示判定，不打印值）。
func (c *Config) HasInlineSecrets() bool {
	return c.inlineSecrets
}

// applyEnv 环境变量覆盖：AUTH_TOKEN / HEXSTRIKE_URL / MAX_PROJECT_TOKENS /
// LLM_BASE_URL / LLM_API_KEY / LLM_MODEL / LLM_MOCK / PRICE_IN / PRICE_OUT。
func (c *Config) applyEnv() {
	setStr := func(dst *string, key string) {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			*dst = v
		}
	}
	setStr(&c.AuthToken, "AUTH_TOKEN")
	setStr(&c.AdminUser, "ADMIN_USER")
	setStr(&c.AdminPassword, "ADMIN_PASSWORD")
	// v6.1.0（S1 修复方案⑨）：管理员密码哈希环境变量注入——配置文件不落明文口令。
	setStr(&c.AdminPasswordHash, "ADMIN_PASSWORD_HASH")
	setStr(&c.HexStrikeURL, "HEXSTRIKE_URL")
	setStr(&c.AutoApprove, "AUTO_APPROVE")
	setStr(&c.LLM.BaseURL, "LLM_BASE_URL")
	setStr(&c.LLM.APIKey, "LLM_API_KEY")
	setStr(&c.LLM.Model, "LLM_MODEL")
	setStr(&c.LLM.Protocol, "LLM_PROTOCOL")
	if v := strings.TrimSpace(os.Getenv("LLM_MOCK")); v != "" {
		c.LLM.Mock = v == "true" || v == "1" || v == "yes"
	}
	if v := strings.TrimSpace(os.Getenv("MAX_PROJECT_TOKENS")); v != "" {
		var n int64
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
			c.MaxProjectTokens = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("PRICE_IN")); v != "" {
		if _, err := fmt.Sscanf(v, "%f", &c.PricePer1MInput); err == nil {
		}
	}
	if v := strings.TrimSpace(os.Getenv("PRICE_OUT")); v != "" {
		if _, err := fmt.Sscanf(v, "%f", &c.PricePer1MOutput); err == nil {
		}
	}
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = ":8787"
	}
	if c.DataDir == "" {
		c.DataDir = "./projects"
	}
	if c.WebDir == "" {
		c.WebDir = "./web"
	}
	if c.LLM.Model == "" {
		c.LLM.Model = "gpt-4o"
	}
	if strings.TrimSpace(c.LLM.Protocol) == "" {
		c.LLM.Protocol = "openai"
	}
	if c.LLM.MaxTokens == 0 {
		c.LLM.MaxTokens = 4096
	}
	// v6.0.1 P1：LLM 时限/重试默认值（fix-plan 默认参数表：300s/4 次/2s/20s/32MiB）。
	// 配置无效或缺失时取安全默认并继续——不得退化为无限等待（fail-safe 而非 fail-open）。
	if c.LLM.RequestTimeoutSec <= 0 {
		c.LLM.RequestTimeoutSec = 300
	}
	if c.LLM.MaxRetries == 0 {
		c.LLM.MaxRetries = 4 // v8.2.0 E9：仅缺省归一；显式负值=禁用重试（client.go 单次尝试语义）直通
	}
	if c.LLM.RetryBaseSec <= 0 {
		c.LLM.RetryBaseSec = 2
	}
	if c.LLM.RetryMaxSec <= 0 {
		c.LLM.RetryMaxSec = 20
	}
	if c.LLM.ResponseMaxBytes <= 0 {
		c.LLM.ResponseMaxBytes = 32 << 20
	}
	// v7.5.0 Token 成本总案默认值（E2/B2/C1/C3/C6——默认值=现行口径或方案核对结论的安全侧）
	if c.LLM.AuxMaxTokens <= 0 {
		// v8.3.1 F2（监控某 tokens 耗尽项目实证 P1）：4096→8192——glm-5.3-flash 思考模式
		// 4096 下 reasoning 仍吃光预算正文恒空（红蓝环/反思门确定性空回复 fail-fast 后
		// 需要预算本身够用）；非思考模型多出配额不产生实际成本（按量计费）。
		c.LLM.AuxMaxTokens = 8192
	}
	// v7.6.0（A1③ 防回退）：辅助输出下限护栏——思考型模型把预算耗在 reasoning 上，配置低于
	// 2048 会复现「正文恒空」故障（实证的两个实战项目：1024 下 27 次调用零产出）。
	if c.LLM.AuxMaxTokens > 0 && c.LLM.AuxMaxTokens < 2048 {
		log.Printf("[config] aux_max_tokens=%d 低于思考型模型安全下限，已抬升至 2048（v7.6.0 A1 防回退）", c.LLM.AuxMaxTokens)
		c.LLM.AuxMaxTokens = 2048
	}
	// v8.3.0 A5（提速降本方案）：stable 默认启用——47 工具恒定下发吃前缀缓存；
	// S1 越界由工具门+治理门双保护（v7.6.0 E7"隐藏≠拦截"已修，掩码仅为 UX）；
	// 显式 "trimmed" 仍被尊重（回退口径）。
	if c.Engine.ToolMaskMode != "trimmed" {
		c.Engine.ToolMaskMode = "stable"
	}
	if c.Engine.SkillIndexMode != "staged" {
		c.Engine.SkillIndexMode = "full" // C1：默认全量索引；staged 须过 eval 盲挖回归后开启（方案核对结论）
	}
	// v8.2.0 E9：负值=不设顶直通（引擎侧 sumCap>0 判定即无上限），不再吞成 0→800；
	// 0/缺省=默认 800；注释同步口径（原注释「<=0=不设顶」与实现矛盾）
	if c.Engine.PackSummaryCap == 0 {
		c.Engine.PackSummaryCap = 800 // C3：800 字符保骨架，完整版在交付物文件内
	}
	// v8.2.0 E9（三视角审计·工程 F4）：host_gate 两项补 applyDefaults（消除引擎侧双源 fallback）
	if c.Guard.HostGateMinHosts == 0 {
		c.Guard.HostGateMinHosts = 5
	}
	if c.Guard.HostReachabilityMinAttempts == 0 {
		c.Guard.HostReachabilityMinAttempts = 2
	}
	if c.Engine.PackCoverageCap <= 0 {
		c.Engine.PackCoverageCap = 30
	}
	if c.Engine.PackSubtaskCap <= 0 {
		c.Engine.PackSubtaskCap = 25
	}
	if c.Engine.SprintVTCap <= 0 {
		c.Engine.SprintVTCap = 15
	}
	// v8.3.0 A2（提速降本方案）：strict 默认启用——v8.2.0 S9 已修复候选 open/教训块
	// 省略缺陷（启用阻塞消除）；显式 "legacy" 仍被尊重（回退口径）。
	if c.Engine.PackBudgetMode != "legacy" {
		c.Engine.PackBudgetMode = "strict"
	}
	if c.Engine.PackStrictBytes <= 0 {
		c.Engine.PackStrictBytes = 60 * 1024 // C6：strict 触发阈值（默认 60KB）
	}
	if c.Engine.MaxStageIterations == 0 {
		// v7.6.0（B2 用户决策②「进一步放宽」）：40→120——实证 某实战项目 S4 首轮 120 轮未收口
		// （236 端点大攻击面），40/60 基线对单目标大面标定不足；倍增/per-target 自适应照旧叠加。
		c.Engine.MaxStageIterations = 120
	}
	// v7.6.0（B2③）：预算耗尽自动收割-续跑一次（默认开启）——首耗尽不再暂停等人工提额；
	// 第二次耗尽仍走 pause。显式 false 恢复旧行为。
	if c.Engine.BudgetAutoResume == nil {
		t := true
		c.Engine.BudgetAutoResume = &t
	}
	if c.Engine.ResumeGrantPct <= 0 {
		c.Engine.ResumeGrantPct = 25 // v7.7.2：手动继续=追加消费授权（每次续跑 +25% 上限；0=关闭）
	}
	if c.Engine.ConvergenceRounds <= 0 {
		c.Engine.ConvergenceRounds = 3 // v7.7.0 P1：连续 3 轮无新增确证即注入收敛信号（0=关闭；触发另需 27 类无 queued + 候选无 open）
	}
	if c.Engine.ProbeTiering == nil {
		t := true
		c.Engine.ProbeTiering = &t // v7.7.1：红队模式默认开（合规项目显式 false）
	}
	if len(c.Engine.BaselineTierClasses) == 0 {
		c.Engine.BaselineTierClasses = []string{"C-24", "C-25"} // v7.7.1：TLS/邮件安全 + 安全头（实测产出全低危、消耗约 20-25% 覆盖轮次）
	}
	if c.Engine.CompactionTargetPct <= 0 {
		c.Engine.CompactionTargetPct = 70
	}
	if c.Engine.AskBarrierTimeoutSec <= 0 {
		c.Engine.AskBarrierTimeoutSec = 600
	}
	if c.Engine.CompactionTargetPct > 90 {
		c.Engine.CompactionTargetPct = 90
	}
	// v7.6.0（C4）：项目 token 护栏默认 55M——实证双任务累计 31.9M/44.0M（S7/S8 尚未全部跑完），
	// 0=不限制使 28M~44M 量级消耗无上限守护（实测样本《Token成本总案》裁决）。显式 -1=不限制。
	if c.MaxProjectTokens == 0 {
		c.MaxProjectTokens = 55_000_000
	}
	if c.Engine.MaxConcurrentExec == 0 {
		c.Engine.MaxConcurrentExec = 8 // v7.1.0 E6'（runtime-audit R5）：并发闸 4→8——慢任务占闸曾致 11 个 killed 任务纯烧 244 分钟；批处理吞吐优先，ROE 限速由命令级 --max-rate/行为预算器约束
	}
	if c.Engine.CommandTimeoutSec == 0 {
		c.Engine.CommandTimeoutSec = 300
	}
	if c.Engine.MaxOutputBytes == 0 {
		c.Engine.MaxOutputBytes = 200 * 1024
	}
	if len(c.Guard.Forbidden) == 0 {
		c.Guard.Forbidden = defaultForbidden
	}
	if len(c.Guard.HighRisk) == 0 {
		c.Guard.HighRisk = defaultHighRisk
	}
	if len(c.Guard.MedRisk) == 0 {
		c.Guard.MedRisk = defaultMedRisk
	}
	if len(c.Guard.ReadOnly) == 0 {
		c.Guard.ReadOnly = defaultReadOnly
	}
	if len(c.Guard.Sensitive) == 0 {
		c.Guard.Sensitive = defaultSensitive
	}
	if c.Engine.ChatToolRounds <= 0 {
		c.Engine.ChatToolRounds = 24
	}
	if c.Engine.AsyncTimeoutSec <= 0 {
		c.Engine.AsyncTimeoutSec = 3600 // v3.2.0：run_async 默认超时与工具文档口径一致
	}
	if c.Engine.SpillBytes == 0 {
		c.Engine.SpillBytes = 16 * 1024 // v3.3.0：16KB 以上输出溢出落盘
	}
	if c.Engine.ContextBudgetTokens <= 0 {
		c.Engine.ContextBudgetTokens = 100000 // v3.3.0：消息链预算（实测 125k+ 注意力稀释/超限硬失败的收敛线）
	}
	if c.Engine.ContextKeepRecent <= 0 {
		c.Engine.ContextKeepRecent = 10
	}
	// v7.0.0：OOB 回连通道默认值（mode=auto 回退链；轮询 30s；A2 HTTP 监听 8899；B 候选健康序）
	if strings.TrimSpace(c.OOB.Mode) == "" {
		c.OOB.Mode = "auto"
	}
	c.OOB.Mode = strings.ToLower(strings.TrimSpace(c.OOB.Mode))
	switch c.OOB.Mode {
	case "auto", "local", "public", "custom", "off":
	default:
		c.OOB.Mode = "auto"
	}
	if c.OOB.PollIntervalSec <= 0 {
		c.OOB.PollIntervalSec = 30
	}
	if c.OOB.PollIntervalSec < 5 {
		c.OOB.PollIntervalSec = 5 // 限频下限：公共通道轮询不得打爆 API
	}
	if strings.TrimSpace(c.OOB.Local.SubMode) == "" {
		c.OOB.Local.SubMode = "auto"
	}
	if c.OOB.Local.HTTPPort <= 0 {
		c.OOB.Local.HTTPPort = 8899
	}
	if strings.TrimSpace(c.OOB.Public.Server) == "" {
		c.OOB.Public.Server = "oast.pro,oast.me,oast.live,webhook.site"
	}
	if strings.TrimSpace(c.OOB.Custom.Kind) == "" {
		c.OOB.Custom.Kind = "interactsh"
	}
	if c.Engine.BarrierTimeoutSec <= 0 {
		c.Engine.BarrierTimeoutSec = 1800 // v3.4.1 修复：默认必须真实生效（此前未配置时=0 即无限等待，与文档承诺相悖）
	}
	// v4.6 K7：空闲护栏默认 120s；-1 显式禁用
	if c.Engine.CommandIdleTimeoutSec == 0 {
		c.Engine.CommandIdleTimeoutSec = 120
	}
	if c.Engine.CommandIdleTimeoutSec < 0 {
		c.Engine.CommandIdleTimeoutSec = 0
	}
	if c.Engine.MaxSubagents == 0 {
		c.Engine.MaxSubagents = 3 // v3.6.0：默认 3 路并发扇出（0 会被此处覆盖为 3，禁用请设负数语义不支持——如需禁用置 max_subagents=-1 视为 0）
	}
	if c.Engine.MaxSubagents < 0 {
		c.Engine.MaxSubagents = 0
	}
	if c.Engine.MaxSubagentRounds <= 0 {
		c.Engine.MaxSubagentRounds = 12
	}
	if c.Engine.PerTargetRounds <= 0 {
		c.Engine.PerTargetRounds = 10 // v4.4：多目标轮次自适应默认每目标 +10 轮（方向二B）
	}
	// v5.5.0：预算耗尽策略（默认 pause——未完成阶段不得假装完成）与回环上限（默认 3，沿用原值）
	if c.Engine.BudgetExhaustedPolicy == "" {
		c.Engine.BudgetExhaustedPolicy = "pause"
	}
	c.Engine.BudgetExhaustedPolicy = strings.ToLower(strings.TrimSpace(c.Engine.BudgetExhaustedPolicy))
	if c.Engine.BudgetExhaustedPolicy != "pause" && c.Engine.BudgetExhaustedPolicy != "auto_close" {
		c.Engine.BudgetExhaustedPolicy = "pause"
	}
	if c.Engine.LoopbackMaxRuns <= 0 {
		c.Engine.LoopbackMaxRuns = 3
	}
	// v4.8 W5 行为预算器：批量动作配额（默认 12 次/10 分钟）与冷却时长（默认 5 分钟，完全静默）
	if c.Engine.BatchQuotaPer10Min <= 0 {
		c.Engine.BatchQuotaPer10Min = 12
	}
	if c.Engine.BatchCooldownMin <= 0 {
		c.Engine.BatchCooldownMin = 5
	}
	if c.Engine.AutoResume == nil {
		t := true
		c.Engine.AutoResume = &t // v3.7.7：默认自动续跑（重启/部署不再丢任务）
	}
	// v6.1.0（S1 修复方案）：治理硬门缺省开启——显式 false 才回退，缺字段不允许静默关闭。
	setTrue := func(p **bool) {
		if *p == nil {
			t := true
			*p = &t
		}
	}
	setTrue(&c.Guard.EnforceAuthorization)
	setTrue(&c.Guard.BlockShadowAssets)
	setTrue(&c.Guard.EnforceAssetScope)
	setTrue(&c.Guard.EnforceS1L0)
	setTrue(&c.Guard.EnforceS1Closure)
	setTrue(&c.Guard.EnforceS2Closure)
	setTrue(&c.Guard.EnforceBatchScope)
	setTrue(&c.Guard.EnforceS3Closure)
	setTrue(&c.Guard.EnforceTargetClassMatrix)
	setTrue(&c.Guard.EnforcePlanHandover)
	setTrue(&c.Guard.EnforceEndpointMatrix)
	setTrue(&c.Guard.EnforceS5V3Handover)
	setTrue(&c.Guard.EnforceTHBackfill)
	setTrue(&c.Guard.EnforceS3EndpointTable)
	setTrue(&c.Guard.EnforceS5TargetRecon)
	setTrue(&c.Guard.EnforceSpecTargetRecon)
	setTrue(&c.Guard.EnforceS6TargetRecon)
	setTrue(&c.Guard.EnforceS6Deliverables)
	setTrue(&c.Guard.EnforceS7StrictFollowUpPool)
	setTrue(&c.Guard.EnforceS8FindingReportRecon)
	setTrue(&c.Guard.EnforceSpecClosure)
	setTrue(&c.Guard.EnforceROERuntime)
	setTrue(&c.Guard.RequireS1ROEAck)
	setTrue(&c.Guard.EnforceFindingEvidence) // v8.8.0 P0-05：零证据确证拒绝（缺省 true，显式化防 nil 消费）
	setTrue(&c.Guard.EnforceIdentityMatrix) // v8.9.0：灰盒身份矩阵缺口门（缺省 true，显式化防 nil 消费）
	setTrue(&c.Guard.EnforceClaimsReverify) // v9.0.0：确证 claims 收口复验（缺省 true，显式化防 nil 消费）
	setTrue(&c.Guard.EnforceRefutationCheck) // v9.0.0：反证门（缺省 true，显式化防 nil 消费）
	setTrue(&c.Guard.EnforceS8KeyFigureRecon) // v8.8.0 P0-06：报告关键数字对账门（缺省 true，显式化防 nil 消费）
	// v8.4.0 方案v2 新增旗标归一化（缺省 true——与 FlagOrDefault 兜底同口径，显式化防
	// 未来直接读字段的消费方拿到 nil）
	setTrue(&c.Guard.ScopeSubdomainInherit)
	setTrue(&c.Guard.EnforceL0FleetBaseline)
	setTrue(&c.Guard.EnforceTerminalDepthStates)
	setTrue(&c.Guard.EnforceDeliverableLint)
	setTrue(&c.Guard.EnforceTicketHardClosure)
	setTrue(&c.Guard.EnforceSiblingRecon)
	setTrue(&c.Guard.EnforceSpecAA1Probe)
	setTrue(&c.Guard.EnforceRetestAssertion)
	setTrue(&c.Guard.RequireS1OOBChannel)
	setTrue(&c.Guard.LessonBehaviorPerTarget)
	setTrue(&c.Guard.AssetMetadataValidation)
	if c.AdminUser == "" {
		c.AdminUser = "admin"
	}
	// v6.1.0（S1 修复方案⑨）：移除默认管理员密码回填——公开文档化默认口令不再允许
	// 空配置静默生效；凭据缺失时 Load fail-fast（见 validateSecrets），运维经
	// ADMIN_PASSWORD_HASH（推荐，配置零明文）或 ADMIN_PASSWORD 环境变量注入。
	// v7.1.0（用户决策）：全局默认审批策略改为 engine——L1 直接自动批准；L2 由裁决器按
	// 「存在性证明语义白名单 + 配额」确定性裁决，拒绝即走保守路径，不进人工屏障。
	// manual/l1/all 三档保留可显式回退；治理九门与 execution profile 前置拦截不变，
	// engine 档只改变「谁来触发裁决」，不改变「什么被允许」。
	if c.AutoApprove != "engine" && c.AutoApprove != "manual" && c.AutoApprove != "l1" && c.AutoApprove != "all" {
		c.AutoApprove = "engine"
	}
	// v7.1.0：PAE 自主决策框架默认值（docs/优化方案 §3.2 规则集参数表）。
	if c.Autonomy.LoopbackCapMax <= 0 {
		c.Autonomy.LoopbackCapMax = 8
	}
	if c.Autonomy.ProposalsPerStage <= 0 {
		c.Autonomy.ProposalsPerStage = 6
	}
	if c.Autonomy.MutationCampaignPerStage <= 0 {
		c.Autonomy.MutationCampaignPerStage = 3
	}
	if c.Autonomy.DepthUnitRoundCap <= 0 {
		c.Autonomy.DepthUnitRoundCap = 8
	}
	if c.Autonomy.ExplorerConcurrent <= 0 {
		c.Autonomy.ExplorerConcurrent = 1
	}
	if c.Autonomy.LateralEdgesPerStage <= 0 {
		c.Autonomy.LateralEdgesPerStage = 5
	}
	if c.Autonomy.BudgetTransfersPerProj <= 0 {
		c.Autonomy.BudgetTransfersPerProj = 2
	}
	if c.Autonomy.EngineL2Per10Min <= 0 {
		c.Autonomy.EngineL2Per10Min = 20
	}
	if c.Autonomy.EngineL2Total <= 0 {
		c.Autonomy.EngineL2Total = 200
	}
}

// 默认风险特征库（可被 config.json 覆盖/扩充）。
var defaultForbidden = []string{
	`rm\s+-rf\s+/`,
	// v5.1.2：破坏性删除变体补全（原仅匹配 `rm -rf /` 字面序——`rm -fr /`、`rm -r -f /`、长选项均漏）
	`rm\s+-fr\s+/`, `rm\s+-r\s+-f\s+/`, `rm\s+(-[a-zA-Z]+\s+)*--recursive\b[^|;]*--force\b[^|;]*\s+/`,
	`rm\s+(-[a-zA-Z]+\s+)*--force\b[^|;]*--recursive\b[^|;]*\s+/`,
	`mkfs`, `:\(\)\{.*\};:`,
	// v5.1.2：dd 落盘目标扩到 vd/nvme/hd（原仅 /dev/sd）；v8.2.0 R5：语序无关 + mapper/泛设备
	`\bdd\b[^|;]*\bof=\s*/dev/`,
	// v8.2.0 R5（三视角审计·红队 A5）语义化补全——格式化族 / 断电族 / 防火墙清空族 / 缓存销毁族
	`mke2fs|mkswap|wipefs`,
	`poweroff|(^|[\s;])init\s+0(\s|$)`,
	`nft\s+flush|ip6tables\s+(-F|-X|-Z|--flush)|iptables\s+(-X|-Z|--flush)`,
	`(?i)flushall|mysqladmin\s+[^|;]*\sdrop\b`,
	`shutdown|reboot|halt\b`, `iptables\s+-F`, `ufw\s+reset`,
	`DROP\s+DATABASE`, `TRUNCATE\s+TABLE`, `--forkbomb`,
	// v2.3.0：无 WHERE 的全表 DELETE / DROP TABLE / TRUNCATE（防误伤全表数据）
	`DROP\s+TABLE\s`, `TRUNCATE\s+(TABLE\s+)?["']?\w`,
	`(?m)DELETE\s+FROM\s+["']?\w+["']?\s*;?\s*(--|#|\s*$)`,
}

var defaultHighRisk = []string{
	`exploit|payload|meterpreter|reverse_shell|bind_shell`,
	`nc\s+-.*-e|ncat\s+-e|bash\s+-i\s+>&`, `sshpass|hydra|medusa`,
	// v8.2.0 R5（三视角审计·红队 A5）：远控/横向/爆破工具全形态——字面变体（nc.traditional -e、
	// msfvenom 生成、impacket 族、socat EXEC）原全落 L1 自动批准。nc 双模式：旗标紧随/旗标后置，
	// 同时覆盖 -lvpe 簇（旧 nc\s+-.*-e 需两个 dash，nc -e 本身即漏）
	`\bnc[a-z.]*\s+-[a-z]*e(\s|$)`, `\bnc[a-z.]*\s+[^|;]*\s+-[a-z]*e(\s|$)`,
	`socat`, `msfvenom`,
	`impacket-`, `patator|ncrack`,
	`sqlmap\s+.*(--dump|--os-shell|--os-cmd|--os-pwn|--file-write|--file-read)`,
	// v8.2.0 R5：dd 任意落盘目标（设备目标已进 FORBIDDEN；文件落盘仍需 L2 审批留痕）
	`\bdd\b[^|;]*\bof=`,
	`mimikatz|secretsdump|hashdump`,
	`\.\/.*poc|python3?\s+.*poc`, `横向|提权|getshell`,
	// v2.3.0：破坏性 SQL 与强制删除一律 L2（审批可见；ROE 禁止破坏性写入时由智能体纪律拒绝）
	`DELETE\s+FROM`, `DROP\s+TABLE`, `TRUNCATE\s+`,
	`UPDATE\s+["']?\w+["']?\s+SET`, `INSERT\s+INTO`,
	`rm\s+(-[a-zA-Z]*f|--force)`,
	// v5.2.0 P1-2 配套：管道执行与系统路径写入属利用形态——即使 all 策略也强制人工
	`(curl|wget)[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`,
	`tee\s+/(etc|usr|bin|sbin|lib|var)/`,
	`>\s*/(etc|usr/lib|usr/local/bin)/`,
	`xargs\s+(ba|z|da)?sh\b`,
	// v8.2.0 R4（三视角审计·红队 A3）："模板即代码"形态强制 L2——NSE 自带 os.execute、
	// nuclei code 协议模板可执行 shell；engine 档 L1 自动批准会使其零摩擦执行，升 L2 后
	// 经同源特征库在裁决层 fail-closed（redteam 档逐项审批留痕）。工作区内相对模板不升 L2。
	`nmap\s+[^|]*--script(-args|-updatedb)?(\s|=)`, `nmap\s+[^|]*\s-sC(\s|$)`,
	`nuclei\s+[^|]*\s-code(\s|$)`, `nuclei\s+[^|]*\s-t\s+(~|/)`,
}

var defaultMedRisk = []string{
	`touch|mkdir|curl\s+.*>-O|wget`, `scp|rsync`,
	`systemctl|service\s+`, `docker\s+run`, `pip\s+install|apt(-get)?\s+install`,
	`nuclei|nmap\s+.*-Pn|masscan`, `写操作|植入|持久化`,
}

// defaultReadOnly L0 只读白名单（v3.2.0 语义变更：段首词锚定 + 危险元字符否决，
// 不再是任意位置的子串匹配；每条为命令段的小写前缀，以空格结尾表示「词 + 参数」）。
// 变更：移除 env（可倒出容器环境变量，含密钥）；补充常用只读文本/系统工具（sort/uniq/cut/tr/
// ps/ss/netstat 等），保证 `cat x | grep y | sort | uniq -c` 类正常侦察管道仍为 L0。
var defaultReadOnly = []string{
	"whoami", "id", "uname", "ifconfig", "ip a", "ip addr", "hostname", "pwd",
	"ls ", "cat", "head", "tail", "file", "echo ", "which", "wait", "true", "false",
	"nmap -sV", "nmap -sn", "dig", "host", "curl -s", "httpx",
	// v6.1.0（S1 修复方案⑦）：WHOIS 注册信息查询是 S1 被动情报清单必查项（纯文本查询，
	// 网络对端是 RIR/注册商 WHOIS 服务器而非目标服务）
	"whois",
	"subfinder", "nuclei -list", "git log", "find ", "grep", "wc",
	"python3 --version", "pip list", "ls -", "cat/", "sort", "uniq",
	"cut", "tr", "ps", "ss -", "netstat ", "stat", "diff",
	"date", "du -", "df -", "sha256sum", "md5sum", "sleep ",
	// v8.2.0 R3（三视角审计·红队 A2）：tee 移出 L0——tee 本质是写命令，相对路径写盘
	// 归 L1 审批（engine 档自动放行仍可用）；管道暂存可用 head/tail/grep 纯读工具替代
	"traceroute", "tracepath",
	// v3.3.0 manual 摩擦回补：纯读文本/编码工具进白名单（管道高频；无命令执行面——
	// awk 有 system()、xargs 可执行、sed 有 w 写盘，维持 L1 不放）
	"jq", "base64", "xxd", "hexdump", "od", "column", "rev", "nl",
}

// defaultSensitive v3.2.0 敏感面特征：命令命中任一模式时，即使整体判定为 L0 只读，
// 也强制降级为 L1（走审批留痕）。防两类事故：① 只读白名单读出引擎自身密钥
// （config.json / 环境变量 / bbolt 库 / SSH 凭据）；② 目标侧凭据文件被无声自动执行。
// 属「宁严勿松」的可配置项（config.json guard.sensitive 覆盖）。
var defaultSensitive = []string{
	// v8.2.0 R2（三视角审计·红队 A1）：config.json/.env 改为无路径锚定的裸特征——
	// 原 /app/ 硬编码路径与实际部署不符产生漏报；裸特征宁严勿松（误伤仅=降级 L2 审批）。
	`config\.json`, `\.env\b`, `secret\.key`, `jiutouniao\.db`, // 引擎自身配置/环境文件/密钥/记忆库
	`/proc/(self|\d+)/environ`,
	// v5.1.2：敏感面 glob/穿越绕过补口（cat /proc/1/en*、/proc/1/../1/environ 类变体）
	`/proc/[^ ]*en(vir|\*)`,
	`\.ssh\b|id_rsa|id_ed25519|authorized_keys`,                   // SSH 凭据（含无尾斜杠路径）
	`\.aws/credentials|\.netrc|\.git-credentials|\.docker/config`, // 云/凭据存档
	`/etc/shadow`, `\.bash_history`,
	`admin_password|admin_password_hash|llm_api_key|auth_token\b`, // 引擎密钥变量名（echo $LLM_API_KEY 等）
	`fofa_key|shodan_api_key|quake_key|zoomeye_key`,               // 测绘 Key（工具可用，但值不进上下文）
}
