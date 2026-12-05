// Package web HTTP API + WebSocket 实时推送 + 静态前端托管。
package web

import (
	"crypto/sha256"
	"encoding/hex"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"jiutouniao/internal/config"
	"jiutouniao/internal/crypto"
	"jiutouniao/internal/engine"
	"jiutouniao/internal/events"
	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
	"jiutouniao/internal/version"
)

type Server struct {
	orch      *engine.Orchestrator
	st        *store.Store
	bus       *events.Bus
	cfg       *config.Config
	webDir    string
	authToken string
	cryptKey  []byte
	sessions  *sessionStore
	captchas  *captchaStore

	loginFailMu sync.Mutex
	loginFails  map[string]*loginFailState // v8.2.0 R11：账号|IP -> 失败计数（5 次/10min 锁定）
}

// loginFailState v8.2.0 R11：登录失败计数窗口。
type loginFailState struct {
	n       int
	locked  bool
	lockTil time.Time
	firstAt time.Time
}

// recordLoginFail v8.2.0 R11（三视角审计·红队 D1②）：登录失败计数——同账号+源 IP
// 10 分钟窗口内第 5 次失败锁定 10 分钟（内存态，重启即清；验证码仍是第一道）。
func (s *Server) recordLoginFail(key string) {
	s.loginFailMu.Lock()
	defer s.loginFailMu.Unlock()
	if s.loginFails == nil {
		s.loginFails = map[string]*loginFailState{}
	}
	st := s.loginFails[key]
	now := time.Now()
	if st == nil {
		s.loginFails[key] = &loginFailState{n: 1, firstAt: now}
		return
	}
	if now.Sub(st.firstAt) > 10*time.Minute {
		*st = loginFailState{n: 1, firstAt: now}
		return
	}
	st.n++
	if st.n >= 5 {
		st.locked = true
		st.lockTil = now.Add(10 * time.Minute)
	}
}

// loginLocked v8.2.0 R11：锁定判定（到期自动解锁）。
func (s *Server) loginLocked(key string) bool {
	s.loginFailMu.Lock()
	defer s.loginFailMu.Unlock()
	st := s.loginFails[key]
	if st == nil {
		return false
	}
	if st.locked && time.Now().After(st.lockTil) {
		st.locked = false
		st.n = 0
		return false
	}
	return st.locked
}

// resetLoginFail v8.2.0 R11：登录成功清除计数。
func (s *Server) resetLoginFail(key string) {
	s.loginFailMu.Lock()
	defer s.loginFailMu.Unlock()
	delete(s.loginFails, key)
}

// loginRateKey v8.2.0 R11：账号+源 IP 组合键。
func loginRateKey(r *http.Request, user string) string {
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i > 0 {
		ip = ip[:i]
	}
	return user + "|" + ip
}

func New(orch *engine.Orchestrator, st *store.Store, bus *events.Bus, cfg *config.Config, webDir string, cryptKey []byte) *Server {
	s := &Server{orch: orch, st: st, bus: bus, cfg: cfg, webDir: webDir, authToken: cfg.AuthToken, cryptKey: cryptKey,
		sessions: newSessionStore(), captchas: newCaptchaStore()}
	// v5.0.0：启动恢复注入命令环境（测绘 Key + 代理变量合并重建；main.go 的 recon 恢复在其前执行，
	// 此处合并重建为最终态）
	s.rebuildCommandEnv()
	// v7.0.0：OOB 回连通道设置恢复（settings 桶覆盖 config.json，secret 解密注入协调器）
	s.restoreOOBSettings()
	return s
}

func (s *Server) Register(mux *http.ServeMux) {
	// 公开：登录三件套与静态资源
	mux.HandleFunc("GET /api/captcha", s.handleCaptcha)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("GET /api/public/info", s.handlePublicInfo)
	mux.HandleFunc("GET /api/settings", s.handleSettingsGet)
	mux.HandleFunc("POST /api/settings/llm", s.handleSettingsLLM)
	mux.HandleFunc("POST /api/settings/recon", s.handleSettingsRecon)
	mux.HandleFunc("GET /api/settings/models", s.handleModelsGet)
	mux.HandleFunc("POST /api/settings/models", s.handleModelsSave)
	mux.HandleFunc("DELETE /api/settings/models", s.handleModelsDelete)
	mux.HandleFunc("POST /api/settings/models/test", s.handleModelsTest)           // v5.4.0：连通性测试
	mux.HandleFunc("POST /api/settings/models/available", s.handleModelsAvailable) // v5.4.0：服务商模型列表拉取（POST——api_key 走 body 不进 URL）
	mux.HandleFunc("POST /api/settings/price", s.handlePrice)
	// v5.0.0 代理模块 + 设备连接启用按钮
	mux.HandleFunc("GET /api/settings/proxy", s.handleProxyGet)
	mux.HandleFunc("POST /api/settings/proxy", s.handleProxySave)
	mux.HandleFunc("POST /api/settings/proxy/test", s.handleProxyTest)
	// v7.0.0 OOB 回连通道设置（三模式：本机自建/公共/用户自设；保存热生效）
	mux.HandleFunc("GET /api/settings/oob", s.handleSettingsOOBGet)
	mux.HandleFunc("POST /api/settings/oob", s.handleSettingsOOBSave)
	mux.HandleFunc("POST /api/settings/oob/test", s.handleSettingsOOBTest)
	mux.HandleFunc("POST /api/devices/action", s.handleDeviceAction)
	// 需认证
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/heads", s.handleHeads)
	mux.HandleFunc("GET /api/devices", s.handleDevices)
	mux.HandleFunc("GET /api/heads/{id}", s.handleHeadDetail)
	mux.HandleFunc("GET /api/skills", s.handleSkills)
	mux.HandleFunc("POST /api/projects", s.handleCreateProject)
	// v8.4.0 方案v2 §2.7：存量项目 ROE 红线一次性单击确认（authorized=true 前提，幂等）
	mux.HandleFunc("POST /api/projects/{id}/roe-ack", s.handleConfirmROEAck)
	// v8.8.0 P0-01（方案 §14.1）：后渗透显式动作级授权——s6 重跑旁路的正道补授权入口
	//（authorized=true 前提，幂等；引擎侧审计留痕 approved_by=post-exploit-auth）
	mux.HandleFunc("POST /api/projects/{id}/authorize-post-exploit", s.handleAuthorizePostExploit)
	mux.HandleFunc("GET /api/projects", s.handleListProjects)
	mux.HandleFunc("GET /api/projects/{id}", s.handleGetProject)
	mux.HandleFunc("GET /api/projects/{id}/coverage", s.handleCoverage)
	// v3.9.5 对账视图：自述面清单条目归宿 + 清单外发现计数（覆盖度页签）
	mux.HandleFunc("GET /api/projects/{id}/reconciliation", s.handleReconciliation)
	// v7.1.0 自主决策账本：PAE（提议-裁决-升维）全程留痕——「自主决策」页签与 S8 复盘章同源
	mux.HandleFunc("GET /api/projects/{id}/autonomy", s.handleAutonomy)
	// v3.7.0 控制台可视化：黑板/战利品/子代理/教训 只读接口（与引擎新状态层对齐）
	mux.HandleFunc("GET /api/projects/{id}/facts", s.handleFacts)
	mux.HandleFunc("GET /api/projects/{id}/usage-calls/top", s.handleUsageTop) // v8.3.0 C1：成本大头视图
	mux.HandleFunc("GET /api/projects/{id}/loot", s.handleLoot)
	mux.HandleFunc("GET /api/projects/{id}/subagents", s.handleSubAgents)
	// v9.1.2（方案 §5.1）：身份台账只读接口——七态标注/失效警示/凭据引用/身份维覆盖登记率
	//（与 facts/loot/subagents 同款只读模式；引擎侧 IdentitySnapshots 单一事实源零新逻辑）
	mux.HandleFunc("GET /api/projects/{id}/identities", s.handleIdentities)
	// v9.2.1（方案 §6.3）：红队任务卡只读接口——active 卡类别/目标/状态/到期指挥室可见
	mux.HandleFunc("GET /api/projects/{id}/rt-cards", s.handleRTCards)
	// v10.0.0（方案 01-WEB-UI-V1.0 §4）：审计事件只读接口——治理决策链指挥室可见
	mux.HandleFunc("GET /api/projects/{id}/audit-events", s.handleAuditEvents)
	// v10.0.0（方案 01-WEB-UI-V1.0 UI-06）：Permit 状态只读接口——签发/消费/时效可见
	mux.HandleFunc("GET /api/projects/{id}/permits", s.handlePermits)
	// v10.0.1（P1-05）：调度/引擎/沙箱运行投影 + 红队卡 CRUD
	mux.HandleFunc("GET /api/projects/{id}/task-graph/{stage}", s.handleTaskGraph)
	mux.HandleFunc("GET /api/projects/{id}/engines/runtime", s.handleEnginesRuntime)
	mux.HandleFunc("GET /api/projects/{id}/sandboxes", s.handleSandboxes)
	mux.HandleFunc("POST /api/projects/{id}/rt-cards", s.handleRTCardCreate)
	mux.HandleFunc("POST /api/projects/{id}/rt-cards/{cardId}/revoke", s.handleRTCardRevoke)
	mux.HandleFunc("GET /api/lessons", s.handleLessons)
	mux.HandleFunc("GET /api/projects/{id}/files", s.handleFiles)
	mux.HandleFunc("GET /api/projects/{id}/file", s.handleFileContent)
	mux.HandleFunc("POST /api/projects/{id}/start", s.handleStart)
	mux.HandleFunc("POST /api/projects/{id}/kill", s.handleKill)
	mux.HandleFunc("DELETE /api/projects/{id}", s.handleProjectDelete) // v5.3.5：彻底删除（记录+工作区）
	mux.HandleFunc("POST /api/projects/{id}/stage/{stage}/run", s.handleRunStage)
	mux.HandleFunc("GET /api/projects/{id}/report", s.handleReport)
	mux.HandleFunc("POST /api/approvals/{id}/decide", s.handleDecide)
	mux.HandleFunc("POST /api/projects/{id}/chat", s.handleChat)
	mux.HandleFunc("GET /api/projects/{id}/chat", s.handleChatHistory)
	mux.HandleFunc("DELETE /api/projects/{id}/chat", s.handleChatReset)
	mux.HandleFunc("GET /api/projects/{id}/stream", s.handleStream)
	mux.HandleFunc("POST /api/projects/{id}/policy", s.handlePolicy)
	mux.HandleFunc("POST /api/asks/{id}/answer", s.handleAskAnswer)
	mux.HandleFunc("GET /ws", s.handleWS)
	// v8.3.1（UI 审计 P0#2/#3）：静态资源带 hash → 指纹文件长缓存 + gzip 压缩传输；
	// 无指纹入口（/、index.html）保持 no-store（UI 更新即时生效语义不变）。
	mux.Handle("/", s.noCacheHTML(s.gzip(http.FileServer(http.Dir(s.webDir)))))
}

// noCache 静态资源禁缓存：UI 更新即时生效，避免浏览器停留在旧版页面。
func (s *Server) noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		next.ServeHTTP(w, r)
	})
}

// noCacheHTML v8.3.1：仅对无指纹入口（/、/index.html）保持 no-store；
// 带 hash 的 /assets/* 改为长缓存（immutable）——指纹文件名的意义就是永久缓存，
// 原 no-store 一刀切使每次进入全量重下 3.9MB。
func (s *Server) noCacheHTML(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/" || p == "/index.html" {
			w.Header().Set("Cache-Control", "no-store, must-revalidate")
		} else if strings.HasPrefix(p, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		next.ServeHTTP(w, r)
	})
}

// gzip v8.3.1：静态资源响应压缩——原实现零压缩，544KB 的 AppChart 原样传输
// （gzip 后 ~185KB，省 66%）。仅对静态 GET 且客户端支持时压缩；API 走既有通道不动。
func (s *Server) gzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			(!strings.HasPrefix(r.URL.Path, "/assets/") && r.URL.Path != "/" && r.URL.Path != "/index.html") {
			next.ServeHTTP(w, r)
			return
		}
		gz := gzip.NewWriter(w)
		defer gz.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Del("Content-Length")
		// 压缩写前置一个 ResponseWriter 包装，使 FileServer 的 Size 头被移除后仍正常
		next.ServeHTTP(gzipWriter{ResponseWriter: w, Writer: gz}, r)
	})
}

type gzipWriter struct {
	http.ResponseWriter
	Writer *gzip.Writer
}

func (g gzipWriter) Write(b []byte) (int, error) { return g.Writer.Write(b) }

// Middleware 供 main 将认证应用于整个 mux（API + 静态 + WS）。
// LimitBody v8.2.0 E8（三视角审计·工程 D2）：全局请求体上限 8MB——公开路径
// （登录/验证码）此前同样无限制，大 body 可内存放大；超限 413。
func (s *Server) LimitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const maxBody = int64(8 << 20)
		if r.ContentLength > maxBody { // 已知长度超限直接 413（不读不缓冲）
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil { // 未知长度（chunked）经 MaxBytesReader 截断（读时报错）
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		next.ServeHTTP(w, r)
	})
}

// Middleware 认证中间件入口（带认证的全局链）。
func (s *Server) Middleware(next http.Handler) http.Handler {
	return s.withAuth(next)
}

// withAuth 认证中间件：静态资源与登录接口放行；API/WS 一律需要「会话令牌或 API 令牌」。
func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		publicAPI := p == "/api/captcha" || p == "/api/login" || p == "/api/public/info"
		if !strings.HasPrefix(p, "/api") && !strings.HasPrefix(p, "/ws") || publicAPI {
			next.ServeHTTP(w, r)
			return
		}
		if s.checkToken(r) {
			next.ServeHTTP(w, r)
			return
		}
		writeErr(w, 401, fmt.Errorf("未登录或会话过期"))
	})
}

func (s *Server) debugCaptcha() bool { return s.cfg.DebugCaptcha }

// checkToken 接受：登录会话令牌（Bearer/?token=）或静态 API 令牌。
func (s *Server) checkToken(r *http.Request) bool {
	// v8.2.0 R11（三视角审计·红队 D1①）：query token 收敛——token 进 URL 会落访问日志/
	// 代理日志/浏览器历史；REST 默认仅 Header，/ws 握手保留（浏览器 WebSocket 无法设
	// Header）；allow_token_query=true 兼容旧部署一个版本。
	tok := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimPrefix(h, "Bearer ")
	} else if q := r.URL.Query().Get("token"); q != "" {
		if strings.HasPrefix(r.URL.Path, "/ws") || (s.cfg != nil && s.cfg.AllowTokenQuery) {
			tok = q
		}
	}
	if tok == "" {
		return false
	}
	if s.sessions.valid(tok) {
		return true
	}
	if s.authToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.authToken)) == 1 {
		return true
	}
	return false
}

// ---------- 登录 ----------

func (s *Server) handleCaptcha(w http.ResponseWriter, _ *http.Request) {
	id, svg, code := s.captchas.Generate(s.debugCaptcha())
	resp := map[string]any{"captcha_id": id, "svg": svg}
	if code != "" {
		resp["debug_code"] = code
	}
	writeJSON(w, 200, resp)
}

type loginReq struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	CaptchaID   string `json:"captcha_id"`
	CaptchaCode string `json:"captcha_code"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	// v8.2.0 R11：登录失败锁定（同账号+源 IP 5 次/10min——验证码脚本化自动拉取的兜底）
	rateKey := loginRateKey(r, req.Username)
	if s.loginLocked(rateKey) {
		writeErr(w, 429, fmt.Errorf("登录失败次数过多，账户临时锁定（10 分钟后重试）"))
		return
	}
	if !s.captchas.Verify(req.CaptchaID, req.CaptchaCode) {
		s.recordLoginFail(rateKey)
		writeErr(w, 401, fmt.Errorf("验证码错误或已过期"))
		return
	}
	if !loginCheck(s.cfg, req.Username, req.Password) {
		s.recordLoginFail(rateKey)
		writeErr(w, 401, fmt.Errorf("账号或密码错误"))
		return
	}
	s.resetLoginFail(rateKey)
	tok := s.sessions.create()
	writeJSON(w, 200, map[string]any{
		"token": tok, "user": req.Username, "expires_hours": 24,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		s.sessions.drop(strings.TrimPrefix(h, "Bearer "))
	}
	writeJSON(w, 200, map[string]string{"ok": "logged out"})
}

func (s *Server) handlePublicInfo(w http.ResponseWriter, _ *http.Request) {
	// v8.2.0 R11（三视角审计·红队 D2）：未认证端点最小化——model/protocol/mock/hexstrike
	// 是部署指纹（攻击者选题面），仅保留 app/version（升级检查与部署验收依赖）。
	writeJSON(w, 200, map[string]any{
		"app": "九头鸟（鬼車）", "version": version.App,
	})
}

// defaultModelName 实际生效的默认模型名（多模型注册表 > 基础配置）。
func (s *Server) defaultModelName() string {
	raw, _ := s.st.GetSetting("default_model")
	defID := string(raw)
	if defID != "" {
		for _, m := range s.loadModels() {
			if m.ID == defID {
				return m.Model
			}
		}
	}
	return s.cfg.LLM.Model
}

// ---------- 对话指挥室 ----------

type chatReq struct {
	Message string `json:"message"`
}

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	var req chatReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	projectID := r.PathValue("id")
	if projectID == "_global" {
		projectID = ""
	}
	// v2.6 空闲期指令驱动（PentAGI 单一入口）：paused/created/killed 项目收到启动类指令 → 直接断点续跑
	if projectID != "" && !s.orch.IsRunning(projectID) {
		if handled, reply := s.orch.TryStartFromChat(projectID, req.Message); handled {
			writeJSON(w, 200, map[string]any{"reply": reply, "routed": true, "started": true})
			return
		}
	}
	// 运行中的项目：消息作为指挥室指令注入执行流（PentAGI putUserInput 式），不另起对话轮
	if projectID != "" && s.orch.IsRunning(projectID) {
		s.orch.SendInput(projectID, req.Message)
		writeJSON(w, 200, map[string]any{"reply": "（指令已送达执行流，将在下一轮执行循环注入）", "routed": true})
		return
	}
	reply, err := s.orch.Chat(projectID, req.Message)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"reply": reply})
}

func (s *Server) handleChatHistory(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("id")
	if projectID == "_global" {
		projectID = ""
	}
	msgs := s.orch.ChatHistory(projectID)
	// 读侧清洗：历史对话统一去 AI 化
	for i := range msgs {
		msgs[i].Content = events.SanitizeEmoji(msgs[i].Content)
	}
	writeJSON(w, 200, msgs)
}

func (s *Server) handleChatReset(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("id")
	if projectID == "_global" {
		projectID = ""
	}
	s.orch.ChatReset(projectID)
	writeJSON(w, 200, map[string]string{"ok": "reset"})
}

// handleStream 执行流回填（PentAGI 式消息流持久化）：?after=seq 增量；?tail=N 最新窗口；
// ?before=seq&limit=N 「加载更早」分页（v7.4.3：live+归档联合，历史滚动归档后仍全量可回放）。
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after := int64(0)
	if v := q.Get("after"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &after)
	}
	var recs []*store.StreamRecord
	var last int64
	var exhausted bool
	var err error
	sanitize := func(list []*store.StreamRecord) {
		for _, e := range list {
			e.Text = events.SanitizeEmoji(e.Text)
		}
	}
	switch {
	case q.Get("tail") != "":
		limit := int64(0)
		_, _ = fmt.Sscanf(q.Get("tail"), "%d", &limit)
		recs, last, exhausted, err = s.st.ListStreamTail(r.PathValue("id"), int(limit))
		sanitize(recs)
	case q.Get("before") != "":
		var before, limit int64
		_, _ = fmt.Sscanf(q.Get("before"), "%d", &before)
		_, _ = fmt.Sscanf(q.Get("limit"), "%d", &limit)
		recs, exhausted, err = s.st.ListStreamBefore(r.PathValue("id"), before, limit)
		sanitize(recs)
	default:
		recs, last, err = s.st.ListStream(r.PathValue("id"), after)
		sanitize(recs)
	}
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": recs, "last": last, "exhausted": exhausted})
}

// handleAskAnswer 人工回答「向人提问」（PentAGI ask_user 移植）。
func (s *Server) handleAskAnswer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Answer string `json:"answer"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if strings.TrimSpace(req.Answer) == "" {
		writeErr(w, 400, fmt.Errorf("answer 不能为空"))
		return
	}
	if err := s.orch.AnswerAsk(r.PathValue("id"), req.Answer, "web-operator"); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "answered"})
}

// handlePolicy 更新项目审批策略：engine=引擎裁决档（v7.1.0 全局默认）/ manual=全部人工 / l1=仅L1自动 / all=全部操作自动。
// handleProjectDelete v5.3.5：彻底删除项目（bbolt 全部项目作用域记录 + 工作区目录）。
// 运行中项目拒绝——前端/调用方须先 kill。
func (s *Server) handleProjectDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.orch.DeleteProject(r.PathValue("id")); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoApprove      string `json:"auto_approve"`
		PreApproved      string `json:"pre_approved"`      // v6.0.0：预批准档切换（可空=不改）
		ExecutionProfile string `json:"execution_profile"` // v5.3.1：执行档切换（可空=不改）
		ModelID          string `json:"model_id"`          // v5.4.x：项目级模型切换（可空=不改；非空须在注册表）
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	policy := req.AutoApprove
	// BUG-V101-014（v10.1.0 全流程验证）：文案同步 engine 档（engine 自 v7.1.0 即合法，
	// 原文案误导——engine 档被拒后用户无从知晓合法取值）。
	if policy != "engine" && policy != "manual" && policy != "l1" && policy != "all" {
		writeErr(w, 400, fmt.Errorf("auto_approve 仅支持 engine / manual / l1 / all"))
		return
	}
	if err := s.orch.SetAutoApprove(r.PathValue("id"), policy); err != nil {
		writeErr(w, 400, err)
		return
	}
	// v6.0.0：预批准档随策略接口切换（可空=不改；none=显式关闭预批）
	if req.PreApproved != "" {
		if err := s.orch.SetPreApproved(r.PathValue("id"), req.PreApproved); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	// 执行档随策略接口切换——redteam 是高危显式声明，切换留痕进时间线
	if req.ExecutionProfile != "" {
		if err := s.orch.SetExecutionProfile(r.PathValue("id"), req.ExecutionProfile); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	if req.ModelID != "" {
		found := false
		for _, m := range s.loadModels() {
			if m.ID == req.ModelID {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 400, fmt.Errorf("model_id 不在已配置模型注册表中"))
			return
		}
		if err := s.orch.SetProjectModel(r.PathValue("id"), req.ModelID); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "auto_approve": policy, "execution_profile": req.ExecutionProfile, "model_id": req.ModelID})
}

// ---------- 技能库 / 头管理 ----------

func (s *Server) handleSkills(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.orch.SkillList())
}

func (s *Server) handleHeadDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h, ok := s.orch.Heads()[id]
	if !ok {
		writeErr(w, 404, fmt.Errorf("头不存在"))
		return
	}
	writeJSON(w, 200, h)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (s *Server) handleHeads(w http.ResponseWriter, _ *http.Request) {
	heads := s.orch.Heads()
	out := []*engine.Head{}
	for _, h := range heads {
		out = append(out, h)
	}
	writeJSON(w, 200, out)
}

// handleDevices 实时设备连接状态（v2.7.4）：执行 adb devices -l 与 frida-ls-devices，
// 供「设备连接」页展示真实通道（USB/网络/模拟器）与 frida 注入可用性。工具缺失如实返回。
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out := map[string]any{"checked_at": time.Now().Format(time.RFC3339)}
	if p, e := exec.LookPath("adb"); e == nil {
		out["adb_installed"] = true
		if b, e2 := exec.CommandContext(ctx, p, "devices", "-l").Output(); e2 != nil {
			out["adb_error"] = e2.Error()
		} else {
			raw := strings.TrimSpace(string(b))
			out["adb_raw"] = raw
			out["adb_devices"] = parseAdbDevices(raw)
		}
	} else {
		out["adb_installed"] = false
	}
	if p, e := exec.LookPath("frida-ls-devices"); e == nil {
		out["frida_installed"] = true
		if b, e2 := exec.CommandContext(ctx, p).Output(); e2 != nil {
			out["frida_error"] = e2.Error()
		} else {
			out["frida_devices"] = strings.TrimSpace(string(b))
		}
	} else {
		out["frida_installed"] = false
	}
	writeJSON(w, 200, out)
}

// parseAdbDevices 解析 adb devices -l 输出；transport 按序列号形态推断（ip:port=网络 / emulator-*=模拟器 / 其余=USB）。
func parseAdbDevices(raw string) []map[string]string {
	out := []map[string]string{}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "List of devices") || strings.HasPrefix(ln, "* ") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		d := map[string]string{"serial": f[0], "state": f[1]}
		for _, kv := range f[2:] {
			if i := strings.IndexByte(kv, ':'); i > 0 {
				d[kv[:i]] = kv[i+1:]
			}
		}
		if strings.Contains(d["serial"], "emulator-") {
			d["transport"] = "模拟器"
		} else if _, _, e := net.SplitHostPort(d["serial"]); e == nil {
			d["transport"] = "网络"
		} else {
			d["transport"] = "USB"
		}
		out = append(out, d)
	}
	return out
}

type createReq struct {
	Name             string   `json:"name"`
	Target           string   `json:"target"`
	Scope            string   `json:"scope"`
	ROE              string   `json:"roe"`
	TestType         string   `json:"test_type"`
	TimeWindow       string   `json:"time_window"`
	Contact          string   `json:"contact"`
	SuccessCriteria  string   `json:"success_criteria"`
	AuthInfo         string   `json:"auth_info"`
	ExecutionProfile string   `json:"execution_profile"` // v5.3.1：执行档（空/未知=production_safe）
	PostExploit      bool     `json:"post_exploit"`      // v5.3.7：后渗透勾选（默认 false=s6 整段 skipped）
	StrictScope      *bool    `json:"strict_scope"`
	BudgetTokens     int64    `json:"budget_tokens"`
	Authorized       bool     `json:"authorized"`
	ModelID          string   `json:"model_id"`
	AutoApprove      string   `json:"auto_approve"`
	PreApproved      string   `json:"pre_approved"` // v6.0.0：预批准档 none（默认）/all（全通过）/类别逗号列表（store 层归一化 fail-closed）
	Specializations  []string `json:"specializations"`
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req createReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if !req.Authorized {
		writeErr(w, 400, fmt.Errorf("必须勾选「授权确认」：确认已获书面授权并知悉测试风险后才能创建项目"))
		return
	}
	strict := req.StrictScope == nil || *req.StrictScope
	// v5.4.0：model_id 前置校验——不在注册表直接 400。此前 clientFor 对无效值静默回退默认模型，
	// 用户在创建页的选择被无声丢弃（实证 32/32 项目 model_id 全空）。
	if req.ModelID != "" {
		found := false
		for _, m := range s.loadModels() {
			if m.ID == req.ModelID {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 400, fmt.Errorf("model_id 不在已配置模型注册表中——请在「设置 → 模型配置」先保存该模型，或清空为默认模型"))
			return
		}
	}
	// 执行档白名单校验（redteam 是高危显式声明，创建时即定档并持久化）。
	// 白名单以 engine.ValidProfiles() 为单一事实源，新增档位自动生效。
	if req.ExecutionProfile != "" && !slices.Contains(engine.ValidProfiles(), req.ExecutionProfile) {
		writeErr(w, 400, fmt.Errorf("execution_profile 仅支持 %v", engine.ValidProfiles()))
		return
	}
	p, err := s.orch.CreateProject(&store.Project{
		Name: req.Name, Target: req.Target, Scope: req.Scope, ROE: req.ROE,
		TestType: req.TestType, TimeWindow: req.TimeWindow,
		Contact: req.Contact, SuccessCriteria: req.SuccessCriteria,
		AuthInfo: req.AuthInfo, StrictScope: strict, BudgetTokens: req.BudgetTokens,
		Authorized: req.Authorized, ModelID: req.ModelID, AutoApprove: req.AutoApprove,
		PreApproved:      req.PreApproved, // v6.0.0：预批准档（store.CreateProject 归一化，缺省 none）
		ExecutionProfile: req.ExecutionProfile,
		PostExploit:      req.PostExploit,
		Specializations:  req.Specializations,
		// v7.6.0（E4 用户决策④）：运行时 ROE 复述确认取消——创建页「授权确认」必勾项是唯一
		// 确认点，此处直接置位 ROEAcknowledgedAt（数据同源：roe 全文与确认时间戳在项目记录）。
		// 命令通道随项目创建即放行；ROE 各项硬护栏（L0 门/范围守卫/审批矩阵）不受影响。
		// requestROEAck 屏障仅对无创建确认时间戳的存量项目继续生效（向后兼容）。
		ROEAcknowledgedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, p)
}

// handleConfirmROEAck v8.4.0 方案v2 §2.7：存量项目 ROE 红线一次性单击确认——仅对已确认
// 书面授权的项目置位 ROEAcknowledgedAt（幂等；未授权返回 400 fail-closed）。
func (s *Server) handleConfirmROEAck(w http.ResponseWriter, r *http.Request) {
	if err := s.orch.ConfirmROEAck(r.PathValue("id")); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "roe_ack_confirmed"})
}

// handleAuthorizePostExploit v8.8.0 P0-01（方案 §14.1）：后渗透显式动作级授权——
// s6 重跑的正道补授权入口（authorized=true 前提，幂等；引擎侧审计留痕）。
func (s *Server) handleAuthorizePostExploit(w http.ResponseWriter, r *http.Request) {
	if err := s.orch.AuthorizePostExploit(r.PathValue("id")); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "post_exploit_authorized"})
}

func (s *Server) handleListProjects(w http.ResponseWriter, _ *http.Request) {	ps, err := s.st.ListProjects()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if ps == nil {
		ps = []*store.Project{} // 空列表统一返回 []，避免前端拿到 null（O-3）
	}
	writeJSON(w, 200, ps)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.st.GetProject(id)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	findings, _ := s.st.ListFindings(id)
	assets, _ := s.st.ListAssets(id)
	timeline, _ := s.st.ListTimeline(id)
	approvals, _ := s.st.ListApprovals(id)
	evidence, _ := s.st.ListEvidence(id)
	usage, _ := s.st.GetUsage(id)
	subtasks, _ := s.st.ListSubtasks(id)
	asks, _ := s.st.ListAsks(id)
	// v5.3.6 POC 证据回填：模型未提供 poc 的发现，从命令类证据记录自动构建请求/响应对
	// （Input=请求侧，Output=响应侧，标记 backfilled；只读不改库，展示层兜底）
	backfillPOC(findings, evidence)
	archivedSubtasks, _ := s.st.ListArchivedSubtasks(id) // v7.4.3 重建归档：历史计划随 detail 下发
	// v7.5.0（A5 北极星）：调用种类聚合 + 缓存命中率——成本可观测、可归因（PentAGI
	// usageStatsByAgentType 同思路）。命中率分母按协议语义区分：
	// Anthropic 路径 input_tokens 不含缓存 token（有 cache_write 即判 Anthropic 语义）→
	//   hit = read / (in + read + write)；OpenAI 路径 prompt_tokens 已含 cached → hit = read / in。
	callStats := s.st.UsageCallsStats(id)
	cacheHit := 0.0
	if usage != nil && usage.CacheReadTokens > 0 {
		if usage.CacheWriteTokens > 0 { // Anthropic 语义
			denom := float64(usage.InTokens + usage.CacheReadTokens + usage.CacheWriteTokens)
			if denom > 0 {
				cacheHit = float64(usage.CacheReadTokens) / denom
			}
		} else { // OpenAI 语义：prompt 已含 cached
			if usage.InTokens > 0 {
				cacheHit = float64(usage.CacheReadTokens) / float64(usage.InTokens)
			}
		}
	}
	// v10.0.1（P1-05）：证据完整性投影——内容指纹（Input|Output SHA-256 前 16 位）
	// 随证据下发，读取重算比对即可发现事后篡改。
	evOut := make([]map[string]any, 0, len(evidence))
	for _, ev := range evidence {
		evOut = append(evOut, map[string]any{
			"id": ev.ID, "project_id": ev.ProjectID, "stage": ev.Stage, "type": ev.Type,
			"input": ev.Input, "output": ev.Output, "risk": ev.Risk,
			"approved_by": ev.ApprovedBy, "exit_code": ev.ExitCode,
			"duration_ms": ev.DurationMs, "created_at": ev.CreatedAt,
			"sha256": evidenceIntegrity(ev.Input, ev.Output), "integrity": "ok",
		})
	}
	writeJSON(w, 200, map[string]any{
		"project": p, "findings": findings, "assets": assets,
		"timeline": timeline, "approvals": approvals, "evidence": evOut,
		"usage": usage, "subtasks": subtasks, "asks": asks,
		"subtasks_archived": archivedSubtasks,
		"usage_calls":       callStats, // v7.5.0（A5）：按种类（main/subagent/reflect/mentor/brain/adversary/summary/chat）聚合
		"cache_hit_rate":    cacheHit,  // v7.5.0（A5）：前缀缓存命中率（0~1；网关未回传缓存用量时为 0）
		"price_in":          s.cfg.PricePer1MInput, "price_out": s.cfg.PricePer1MOutput,
	})
}

func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	cov, err := s.st.ListCoverage(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, cov)
}

// handleReconciliation v3.9.5 对账视图数据：自述面清单条目归宿 + 清单外发现计数。
func (s *Server) handleReconciliation(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.orch.ReconciliationPublic(r.PathValue("id")))
}

// handleAutonomy v7.1.0 自主决策账本：PAE（提议-裁决-升维）记录 + 效果统计——
// Web「自主决策」页签数据源；与 S8《自主决策复盘》章、autonomy.json 三处同源。
func (s *Server) handleAutonomy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	recs, err := s.st.ListAutonomy(id)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"records": recs, "stats": s.st.AutonomyStats(id)})
}

// handleFiles 工作区文件清单（交付物中心）。
// 参数：dirs=顶层目录白名单（逗号分隔，"."=根目录散落文件，如 ".,deliverables,poc,evidence"）；
//
//	exclude=排除的顶层目录/前缀（逗号分隔）。兼容旧参数 dir（单目录）。
//
// 响应头 X-Total-Count=过滤后总数（截断前），body 仍为最新 80 条的 wsFile 数组。
func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dirs := q.Get("dirs")
	if dirs == "" {
		dirs = q.Get("dir")
	}
	if !validProjectID(r.PathValue("id")) { // BUG-V101-008：同源 ID 白名单门
		writeErr(w, 404, fmt.Errorf("项目不存在"))
		return
	}
	files, total, err := s.orch.ListWorkspaceFilesFilteredPublic(r.PathValue("id"), engine.SplitDirs(dirs), engine.SplitDirs(q.Get("exclude")))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeJSON(w, 200, files)
}

// handleFileContent 读取单个文件内容（文本预览）。
func (s *Server) handleFileContent(w http.ResponseWriter, r *http.Request) {
	if !validProjectID(r.PathValue("id")) { // BUG-V101-008：同源 ID 白名单门
		writeErr(w, 404, fmt.Errorf("项目不存在"))
		return
	}
	content, err := s.orch.ReadFilePublic(r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	writeJSON(w, 200, map[string]string{"content": content})
}

// ---------- v3.7.0 控制台可视化：新状态层只读接口 ----------

// handleUsageTop v8.3.0 C1（提速降本方案）：调用分账「成本大头」聚合——
// 阶段|种类 维度 Top（tokens=in+out），辅助调用与缓存命中随行可见；
// 只读端点，认证由全局 withAuth 覆盖。
func (s *Server) handleUsageTop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, 404, fmt.Errorf("项目不存在"))
		return
	}
	rows := s.st.ListUsageCalls(id, 5000)
	type aggRow struct {
		Key       string `json:"key"`
		Kind      string `json:"kind"`
		Stage     string `json:"stage"`
		Calls     int    `json:"calls"`
		InTokens  int64  `json:"in_tokens"`
		OutTokens int64  `json:"out_tokens"`
		CacheRead int64  `json:"cache_read"`
		Total     int64  `json:"total_tokens"`
		EstimateN int    `json:"estimate_calls"`
	}
	agg := map[string]*aggRow{}
	for _, r2 := range rows {
		k := r2.Stage + "|" + r2.Kind
		a := agg[k]
		if a == nil {
			a = &aggRow{Key: k, Kind: r2.Kind, Stage: r2.Stage}
			agg[k] = a
		}
		a.Calls++
		a.InTokens += r2.InTokens
		a.OutTokens += r2.OutTokens
		a.CacheRead += r2.CacheRead
		a.Total += r2.InTokens + r2.OutTokens
		if r2.Estimate {
			a.EstimateN++
		}
	}
	out := make([]*aggRow, 0, len(agg))
	for _, a := range agg {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Total > out[j].Total })
	if len(out) > 10 {
		out = out[:10]
	}
	writeJSON(w, 200, map[string]any{"rows": out, "calls_total": len(rows)})
}

func (s *Server) handleFacts(w http.ResponseWriter, r *http.Request) {
	facts, err := s.st.ListFacts(r.PathValue("id"), 0)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, facts)
}

func (s *Server) handleLoot(w http.ResponseWriter, r *http.Request) {
	loot, err := s.st.ListLoot(r.PathValue("id"), 0)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, loot)
}

func (s *Server) handleSubAgents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.orch.SubAgentSnapshots(r.PathValue("id")))
}

// handleRTCards v9.2.1（方案 §6.3）：红队任务卡只读投影——st 直读模式（usage-top 同款）。
func (s *Server) handleRTCards(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.st.ListRedTeamTasks(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		row := map[string]any{
			"id": t.ID, "category": t.Category, "target": t.Target,
			"status": t.Status, "max_impact": t.MaxImpact, "time_window": t.TimeWindow,
			"evidence_req": t.EvidenceReq, "stop_condition": t.StopCondition,
			"approval_id": t.ApprovalID, "reason": t.Reason,
			// v10.0.0（UI-07）：精确授权字段投影——白名单/影响级别/配额/消费次数指挥室可见
			"allowed_actions": t.AllowedActions, "max_impact_level": t.MaxImpactLevel,
			"max_execution_count": t.MaxExecutionCount, "consumed_count": t.ConsumedCount,
			"created_at": t.CreatedAt.Format("2006-01-02 15:04:05"),
		}
		if t.ExpiresAt != nil {
			row["expires_at"] = t.ExpiresAt.Format("2006-01-02 15:04:05")
		}
		if t.NotBefore != nil {
			row["not_before"] = t.NotBefore.Format("2006-01-02 15:04:05")
		}
		out = append(out, row)
	}
	writeJSON(w, 200, out)
}

// handleIdentities v9.1.2（方案 §5.1）：身份台账只读投影——直读台账 + 引擎七态标注
// 单一事实源（engine.IdentityStateLabel），零新逻辑；与 usage-top 同款 st 直读模式。
func (s *Server) handleIdentities(w http.ResponseWriter, r *http.Request) {
	ids, err := s.st.ListIdentities(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	out := make([]map[string]any, 0, len(ids))
	for _, x := range ids {
		row := map[string]any{
			"id": x.ID, "name": x.Name, "kind": x.Kind, "state": x.State,
			"state_label": engine.IdentityStateLabel(x), "role": x.Role, "tenant": x.Tenant,
			"target_ref": x.TargetRef, "source": x.Source, "auth_method": x.AuthMethod,
			"credential_ref": x.CredentialRef, "note": x.Note,
			"acquired_at": x.AcquiredAt.Format("2006-01-02 15:04:05"),
			"updated_by":  x.UpdatedBy,
		}
		if x.ExpiresAt != nil {
			row["expires_at"] = x.ExpiresAt.Format("2006-01-02 15:04:05")
		}
		out = append(out, row)
	}
	writeJSON(w, 200, out)
}

// handlePermits v10.0.0（方案 01-WEB-UI-V1.0 UI-06）：Permit 状态只读投影——
// 签发序倒序；审批通过≠已签发≠已消费语义在状态列贯通展示。
func (s *Server) handlePermits(w http.ResponseWriter, r *http.Request) {
	perms, err := s.st.ListPermits(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	out := make([]map[string]any, 0, len(perms))
	for _, x := range perms {
		// v10.0.1（P1-05）：服务端计算有效状态——存储态 active 但已过期/已耗尽的
		// 投影为 expired/exhausted（UI 不再展示与事实不符的"可执行"）。
		valid := x.Status
		switch {
		case x.Status == "active" && time.Now().After(x.ExpiresAt):
			valid = "expired"
		case x.Status == "active" && x.ConsumedCount >= maxInt(1, x.MaxExecutions):
			valid = "exhausted"
		}
		out = append(out, map[string]any{
			"permit_id": x.PermitID, "stage": x.Stage, "approval_id": x.ApprovalID,
			"action_digest": x.ActionDigest, "risk": x.Risk,
			"issued_at": x.IssuedAt.Format("2006-01-02 15:04:05"),
			"expires_at": x.ExpiresAt.Format("2006-01-02 15:04:05"),
			"max_executions": x.MaxExecutions, "consumed_count": x.ConsumedCount,
			"status": x.Status, "valid_status": valid,
		})
	}
	writeJSON(w, 200, out)
}

// maxInt 极小工具（permits 投影配额口径）。
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// handleSandboxes v10.0.1（P1-05）：沙箱实例运行投影——.async job 真实生命周期
//（running/finished/failed/cancelled）+ 装配/要求/守护可用性配置（已配置≠已装配≠可执行）。
// validProjectID BUG-V101-008（历史 BUG-CAND-15）：项目 ID 白名单校验。
// PathValue 参与文件系统路径拼接时必须先过本门——`..`/绝对路径/编码穿越在路由归一化之外
// 再加一道确定性防线（fail-closed：不符合格式即拒绝，不留实现巧合空间）。
// 兼容两种真实格式：现行 JT-<hex>（store 生成）与遗留 P-<alnum[-alnum]>（存量项目）。
// 两种格式都强制：无 `..`、无 `/`、无空白、限定字符集 → 不可能构造路径穿越。
func validProjectID(pid string) bool {
	if len(pid) < 4 || len(pid) > 64 {
		return false
	}
	if strings.ContainsAny(pid, "./\\ 	") || strings.Contains(pid, "..") {
		return false
	}
	if strings.HasPrefix(pid, "JT-") {
		for _, c := range pid[3:] {
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return len(pid) > 3
	}
	if strings.HasPrefix(pid, "P-") {
		for _, c := range pid[2:] {
			if !(c == '-' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				return false
			}
		}
		return len(pid) > 2
	}
	return false
}

func (s *Server) handleSandboxes(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	if !validProjectID(pid) {
		writeErr(w, 404, fmt.Errorf("项目不存在"))
		return
	}
	out := map[string]any{"config": map[string]any{
		"required": s.cfg.Engine.SandboxRequired, "assembled": s.orch != nil && s.orch.SandboxAssembled(),
		"docker_available": engine.DockerAvailablePublic(),
	}}
	jobs := []map[string]any{}
	// v10.0.3（BUG-006）：随配置 DataDir 绝对定位（原相对路径依赖 cwd 巧合）
	asyncDir := filepath.Join(s.cfg.DataDir, pid, ".async")
	if ents, err := os.ReadDir(asyncDir); err == nil {
		for _, en := range ents {
			if !strings.HasSuffix(en.Name(), ".json") {
				continue
			}
			raw, rerr := os.ReadFile(filepath.Join(asyncDir, en.Name()))
			if rerr != nil {
				continue
			}
			var job map[string]any
			if json.Unmarshal(raw, &job) == nil {
				jobs = append(jobs, job)
			}
		}
	}
	out["jobs"] = jobs
	writeJSON(w, 200, out)
}

// handleTaskGraph v10.0.1（P1-05）：阶段任务图拓扑投影——节点状态/依赖/租约/Ready 队列。
func (s *Server) handleTaskGraph(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	stage := r.PathValue("stage")
	g := engine.TaskGraphPublicFromStore(s.st, pid, stage)
	if g == nil {
		writeJSON(w, 200, map[string]any{"stage": stage, "nodes": []any{}, "edges": []any{}})
		return
	}
	g["stage"] = stage
	writeJSON(w, 200, g)
}

// handleEnginesRuntime v10.0.1（P1-05）：引擎运行指标投影——五引擎契约路由 +
// 各主责阶段任务图真实状态统计（PENDING/READY/RUNNING/SUCCEEDED/FAILED/BLOCKED/CANCELLED 计数）。
func (s *Server) handleEnginesRuntime(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	writeJSON(w, 200, engine.EnginesRuntimeFromStore(s.st, pid))
}

// handleRTCardCreate v10.0.1（P1-05）：红队卡创建（写路径过治理——落 pending_approval
// + kind=rt_card 审批工单联动，人工批准后 active；与 record_rt_card 工具同治理语义）。
func (s *Server) handleRTCardCreate(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	var req struct {
		Category       string   `json:"category"`
		Target         string   `json:"target"`
		Reason         string   `json:"reason"`
		MaxImpact      string   `json:"max_impact"`
		TimeWindow     string   `json:"time_window"`
		AllowedActions []string `json:"allowed_actions"`
		EvidenceReq    string   `json:"evidence_req"`
		StopCondition  string   `json:"stop_condition"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	card, aerr := engine.RTCardCreateStore(s.orch, s.st, pid, "s6", req.Category, req.Target, req.Reason,
		req.MaxImpact, req.TimeWindow, req.AllowedActions, req.EvidenceReq, req.StopCondition)
	if aerr != nil {
		writeErr(w, 400, aerr)
		return
	}
	writeJSON(w, 200, card)
}

// handleRTCardRevoke v10.0.1（P1-05）：红队卡撤销（active/pending → cancelled）。
func (s *Server) handleRTCardRevoke(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	cardID := r.PathValue("cardId")
	if err := engine.RTCardRevokeStore(s.st, pid, cardID); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "cancelled", "id": cardID})
}

// evidenceIntegrity v10.0.1（P1-05）：证据内容指纹（Input|Output SHA-256 前 16 位）——
// 下次读取重算比对即可发现事后篡改（追加不可变语义的可验证载体）。
func evidenceIntegrity(input, output string) string {
	h := sha256.Sum256([]byte(input + "|" + output))
	return hex.EncodeToString(h[:])[:16]
}

// handleAuditEvents v10.0.0（方案 01-WEB-UI-V1.0 §4）：审计事件只读投影——
// 直读 DomainRepository 审计事实源（Gateway 决策/状态变化追加记录，时间升序）。
func (s *Server) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	evs, err := s.st.ListAuditEvents(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	out := make([]map[string]any, 0, len(evs))
	for _, x := range evs {
		out = append(out, map[string]any{
			"id": x.ID, "task_id": x.TaskID, "engine_id": x.EngineID,
			"action_id": x.ActionID, "action": x.Action, "decision": x.Decision,
			"reason_code": x.ReasonCode, "policy_version": x.PolicyVersion,
			"correlation_id": x.CorrelationID, "actor": x.Actor,
			"created_at": x.CreatedAt.Format("2006-01-02 15:04:05"),
		})
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleLessons(w http.ResponseWriter, _ *http.Request) {
	lessons, err := s.st.ListLessons(100)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, lessons)
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if err := s.orch.StartProject(r.PathValue("id")); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "started"})
}

func (s *Server) handleKill(w http.ResponseWriter, r *http.Request) {
	// v8.3.5 Bug②（防御纵深）：非 running 项目拒绝熔断——前端按钮 disabled 是第一道，
	// API 直连（curl/脚本）绕过前端时此处为第二道。Kill 幂等安全（重复 kill 不 panic）
	// 但状态覆写（running→killed）不应在非运行态发生。
	id := r.PathValue("id")
	if p, err := s.st.GetProject(id); err == nil && p.Status != "running" {
		writeErr(w, 409, fmt.Errorf("项目 %s 状态为 %s（非 running）——无需熔断", id, p.Status))
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := s.orch.Kill(id, req.Reason); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "killed"})
}

func (s *Server) handleRunStage(w http.ResponseWriter, r *http.Request) {
	// BUG-V101-018：可选 continue_pipeline——重跑收口后自动接续流水线（存在 pending 时）。
	var req struct {
		ContinuePipeline bool `json:"continue_pipeline"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // 空体/无字段=false（向后兼容）
	}
	if err := s.orch.RunStage(r.PathValue("id"), r.PathValue("stage"), req.ContinuePipeline); err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "running"})
}

// handleReport 返回工作区 report.md（阶段8产出）。尚未生成时返回 200+exists:false
// （前端显示占位文案；避免控制台 404 噪音）。
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || strings.Contains(id, "..") || strings.Contains(id, "/") {
		writeErr(w, 400, fmt.Errorf("非法项目 ID"))
		return
	}
	// 报告由 stage8 头写在工作区 report.md；v10.0.3（BUG-006）：随配置 DataDir 绝对定位
	path := filepath.Join(s.cfg.DataDir, id, "report.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, 200, map[string]any{"exists": false, "content": ""})
		return
	}
	// BUG-V101-016 修复（v10.1.0 全流程验证，用户实报：S8 完成但报告页显示「尚未生成」）：
	// 两分支契约统一为 JSON {exists, content}——原存在分支返回裸 text/markdown，
	// 与 v10.1.0 新版 ReportPage 的 {exists, content} 契约错位：统一 api() 层非 JSON
	// 守卫抛错 → 前端 .catch 兜底 exists:false → 报告在盘（87KB）但 UI 永远「尚未生成」。
	writeJSON(w, 200, map[string]any{"exists": true, "content": string(raw)})
}

type decideReq struct {
	Approve bool `json:"approve"`
}

func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	var req decideReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := s.orch.Approver().Decide(r.PathValue("id"), req.Approve, "web-operator"); err != nil {
		writeErr(w, 400, err)
		return
	}
	// v6.0.0：授权扩展工单批准回调——登记资产入台账（scopeGate 白名单自动纳入）并留痕
	// v8.4.0 方案v2 §2.9b：批量工单逐目标登记（Targets 数组；单目标工单回退 Target 旧口径）
	if req.Approve {
		if ap, gerr := s.st.GetApproval(r.PathValue("id")); gerr == nil && ap.Kind == "scope_extension" {
			targets := ap.Targets
			if len(targets) == 0 && ap.Target != "" {
				targets = []string{ap.Target}
			}
			// 复核 M12：逐目标登记尽量推进，失败留痕——已登记目标不回滚（台账追加式），
			// 响应中报部分成功清单供操作者补登
			var failed []string
			for _, tgt := range targets {
				if aerr := s.orch.ApplyScopeExtension(ap.ProjectID, tgt); aerr != nil {
					failed = append(failed, tgt+"（"+aerr.Error()+"）")
				}
			}
			if len(failed) > 0 {
				writeJSON(w, 200, map[string]any{"ok": "partial", "failed": failed})
				return
			}
		}
	}
	writeJSON(w, 200, map[string]string{"ok": "decided"})
}

var upgrader = websocket.Upgrader{
	// v8.2.0 R11（三视角审计·红队 D1③）：CheckOrigin 限同源——无 Origin（非浏览器客户端）
	// 放行；有 Origin 必须与 Host 一致（token 鉴权本身已挡跨站连接，此为纵深）。
	CheckOrigin: func(r *http.Request) bool {
		o := r.Header.Get("Origin")
		if o == "" {
			return true
		}
		u, err := url.Parse(o)
		if err != nil || u.Host == "" {
			return false
		}
		return u.Host == r.Host
	},
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("project")
	if projectID == "" {
		http.Error(w, "missing project", 400)
		return
	}
	// BUG-V101-010 加固（历史 BUG-CAND-16 纵深项）：订阅前校验项目存在——
	// 不存在的 project 不再建立订阅（防非法 ID 探测/无效订阅泄漏 goroutine）；
	// 单租户操作员模型下合法 token 可见全部项目（既有设计口径不变）。
	if _, err := s.st.GetProject(projectID); err != nil {
		http.Error(w, "project not found", 404)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	ch := s.bus.Subscribe(projectID)
	defer s.bus.Unsubscribe(projectID, ch)
	// v8.2.0 E2（三视角审计·工程 A4/D1）：done 退出通道 + 读泵 + 写 deadline——
	// Bus 从不 close channel，原 `range ch` 使页面刷新永久泄漏 goroutine（空闲项目
	// 永无事件驱动退出）；慢客户端无写 deadline 会阻塞整个 Publish 循环。
	done := make(chan struct{})
	go func() { // 读泵：客户端关闭/断开/CloseMessage 即关 done
		defer close(done)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		case payload, ok := <-ch:
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
				return
			}
		}
	}
}

// ---------- 设置（LLM / 空间测绘 Key） ----------

type llmSettings struct {
	Protocol  string `json:"protocol"`
	BaseURL   string `json:"base_url"`
	Model     string `json:"model"`
	APIKeyEnc string `json:"api_key_enc"`
}

type reconSettings struct {
	ShodanKeyEnc string `json:"shodan_enc"`
	FofaEmail    string `json:"fofa_email"`
	FofaKeyEnc   string `json:"fofa_key_enc"`
	QuakeKeyEnc  string `json:"quake_enc"`
	ZoomEyeEnc   string `json:"zoomeye_enc"`
}

func (s *Server) encKey() []byte { return s.cryptKey }

func (s *Server) handleSettingsGet(w http.ResponseWriter, _ *http.Request) {
	resp := map[string]any{
		"llm": map[string]any{
			"protocol": s.cfg.LLM.Protocol, "base_url": s.cfg.LLM.BaseURL,
			"model": s.cfg.LLM.Model, "mock": s.cfg.LLM.Mock,
			"api_key_set": false,
		},
		"recon": map[string]any{
			"shodan": false, "fofa": false, "fofa_email": "", "quake": false, "zoomeye": false,
		},
	}
	if raw, ok := s.st.GetSetting("llm"); ok {
		var ls llmSettings
		if json.Unmarshal(raw, &ls) == nil {
			resp["llm"] = map[string]any{
				"protocol": ls.Protocol, "base_url": ls.BaseURL, "model": ls.Model,
				"api_key_set": ls.APIKeyEnc != "", "mock": false,
			}
		}
	}
	if raw, ok := s.st.GetSetting("recon"); ok {
		var rs reconSettings
		if json.Unmarshal(raw, &rs) == nil {
			resp["recon"] = map[string]any{
				"shodan": rs.ShodanKeyEnc != "", "fofa": rs.FofaKeyEnc != "",
				"fofa_email": rs.FofaEmail, "quake": rs.QuakeKeyEnc != "", "zoomeye": rs.ZoomEyeEnc != "",
			}
		}
	}
	if raw, ok := s.st.GetSetting("pricing"); ok {
		var pr struct {
			In  float64 `json:"in"`
			Out float64 `json:"out"`
		}
		if json.Unmarshal(raw, &pr) == nil {
			resp["pricing"] = pr
		}
	}
	writeJSON(w, 200, resp)
}

type setLLMReq struct {
	Protocol string `json:"protocol"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	APIKey   string `json:"api_key"` // 留空 = 保持已有 Key
}

func (s *Server) handleSettingsLLM(w http.ResponseWriter, r *http.Request) {
	var req setLLMReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	ls := llmSettings{Protocol: req.Protocol, BaseURL: req.BaseURL, Model: req.Model}
	if raw, ok := s.st.GetSetting("llm"); ok {
		var old llmSettings
		if json.Unmarshal(raw, &old) == nil {
			if ls.Protocol == "" {
				ls.Protocol = old.Protocol
			}
			if ls.BaseURL == "" {
				ls.BaseURL = old.BaseURL
			}
			if ls.Model == "" {
				ls.Model = old.Model
			}
			ls.APIKeyEnc = old.APIKeyEnc
		}
	}
	if strings.TrimSpace(req.APIKey) != "" {
		enc, err := crypto.Encrypt(s.encKey(), strings.TrimSpace(req.APIKey))
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		ls.APIKeyEnc = enc
	}
	if ls.BaseURL == "" || ls.Model == "" {
		writeErr(w, 400, fmt.Errorf("base_url 与 model 必填"))
		return
	}
	if ls.Protocol == "" {
		ls.Protocol = "openai"
	}
	raw, _ := json.Marshal(ls)
	_ = s.st.SaveSetting("llm", raw)

	// 热切换：解密构建新客户端并即时生效
	key := ""
	if ls.APIKeyEnc != "" {
		key, _ = crypto.Decrypt(s.encKey(), ls.APIKeyEnc)
	}
	var client llm.Client
	if strings.EqualFold(ls.Protocol, "anthropic") {
		client = llm.NewAnthropic(ls.BaseURL, key)
	} else {
		client = llm.NewOpenAI(ls.BaseURL, key)
	}
	s.orch.SetLLMClient(client)
	s.cfg.LLM.Protocol, s.cfg.LLM.BaseURL, s.cfg.LLM.Model, s.cfg.LLM.Mock = ls.Protocol, ls.BaseURL, ls.Model, false
	log.Printf("[settings] LLM 已热切换: %s %s %s", ls.Protocol, ls.BaseURL, ls.Model)
	writeJSON(w, 200, map[string]any{"ok": true, "api_key_set": ls.APIKeyEnc != ""})
}

type setReconReq struct {
	Shodan    string `json:"shodan"`
	FofaEmail string `json:"fofa_email"`
	FofaKey   string `json:"fofa_key"`
	Quake     string `json:"quake"`
	ZoomEye   string `json:"zoomeye"`
}

func (s *Server) handleSettingsRecon(w http.ResponseWriter, r *http.Request) {
	var req setReconReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	rs := reconSettings{}
	if raw, ok := s.st.GetSetting("recon"); ok {
		_ = json.Unmarshal(raw, &rs)
	}
	rs.FofaEmail = strings.TrimSpace(req.FofaEmail)
	keep := func(old string, nv string) (string, error) {
		if strings.TrimSpace(nv) == "" {
			return old, nil
		}
		return crypto.Encrypt(s.encKey(), strings.TrimSpace(nv))
	}
	var err error
	if rs.ShodanKeyEnc, err = keep(rs.ShodanKeyEnc, req.Shodan); err != nil {
		writeErr(w, 500, err)
		return
	}
	if rs.FofaKeyEnc, err = keep(rs.FofaKeyEnc, req.FofaKey); err != nil {
		writeErr(w, 500, err)
		return
	}
	if rs.QuakeKeyEnc, err = keep(rs.QuakeKeyEnc, req.Quake); err != nil {
		writeErr(w, 500, err)
		return
	}
	if rs.ZoomEyeEnc, err = keep(rs.ZoomEyeEnc, req.ZoomEye); err != nil {
		writeErr(w, 500, err)
		return
	}
	raw, _ := json.Marshal(rs)
	_ = s.st.SaveSetting("recon", raw)

	// 注入命令环境（侦察头直接用 $SHODAN_API_KEY 等）
	env := map[string]string{}
	if k, e := crypto.Decrypt(s.encKey(), rs.ShodanKeyEnc); e == nil && k != "" {
		env["SHODAN_API_KEY"] = k
	}
	if rs.FofaEmail != "" {
		env["FOFA_EMAIL"] = rs.FofaEmail
	}
	if k, e := crypto.Decrypt(s.encKey(), rs.FofaKeyEnc); e == nil && k != "" {
		env["FOFA_KEY"] = k
	}
	if k, e := crypto.Decrypt(s.encKey(), rs.QuakeKeyEnc); e == nil && k != "" {
		env["QUAKE_KEY"] = k
	}
	if k, e := crypto.Decrypt(s.encKey(), rs.ZoomEyeEnc); e == nil && k != "" {
		env["ZOOMEYE_KEY"] = k
	}
	s.rebuildCommandEnv() // v5.0.0：合并测绘 Key+代理变量重建，避免覆写
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- v7.0.0 OOB 回连通道设置（三模式：本机自建/公共/用户自设） ----------

type oobSettings struct {
	Mode            string `json:"mode"`             // auto|local|public|custom|off
	LocalSubMode    string `json:"local_sub_mode"`   // auto|interactsh|listener
	LocalServerURL  string `json:"local_server_url"` // A1：自托管 interactsh-server
	LocalSecretEnc  string `json:"local_secret_enc"`
	LocalHTTPPort   int    `json:"listen_http_port"`
	LocalDNSPort    int    `json:"listen_dns_port"`
	PublicServer    string `json:"public_server"`
	CustomKind      string `json:"custom_kind"` // interactsh|dnslog|webhook
	CustomServerURL string `json:"custom_server_url"`
	CustomSecretEnc string `json:"custom_secret_enc"`
}

func (s *Server) loadOOBSettings() oobSettings {
	var os oobSettings
	if raw, ok := s.st.GetSetting("oob"); ok {
		_ = json.Unmarshal(raw, &os)
	}
	return os
}

// oobConfigFrom 设置态 → 引擎 OOBConfig（settings 覆盖 config.json 字段级合并；secret 解密注入）。
func (s *Server) oobConfigFrom(os oobSettings, base config.OOBConfig) config.OOBConfig {
	out := base // config.json 默认值兜底（applyDefaults 已归一）
	if strings.TrimSpace(os.Mode) != "" {
		out.Mode = os.Mode
	}
	if strings.TrimSpace(os.LocalSubMode) != "" {
		out.Local.SubMode = os.LocalSubMode
	}
	if strings.TrimSpace(os.LocalServerURL) != "" {
		out.Local.ServerURL = os.LocalServerURL
	}
	if os.LocalHTTPPort > 0 {
		out.Local.HTTPPort = os.LocalHTTPPort
	}
	if os.LocalDNSPort != 0 { // 0=保持 config 默认（-1/正数=显式指定）
		out.Local.DNSPort = os.LocalDNSPort
	}
	if strings.TrimSpace(os.PublicServer) != "" {
		out.Public.Server = os.PublicServer
	}
	if strings.TrimSpace(os.CustomKind) != "" {
		out.Custom.Kind = os.CustomKind
	}
	if strings.TrimSpace(os.CustomServerURL) != "" {
		out.Custom.ServerURL = os.CustomServerURL
	}
	if k, e := crypto.Decrypt(s.encKey(), os.LocalSecretEnc); e == nil && k != "" {
		out.Local.Secret = k
	}
	if k, e := crypto.Decrypt(s.encKey(), os.CustomSecretEnc); e == nil && k != "" {
		out.Custom.Secret = k
	}
	return out
}

func (s *Server) handleSettingsOOBGet(w http.ResponseWriter, _ *http.Request) {
	os := s.loadOOBSettings()
	writeJSON(w, 200, map[string]any{
		"mode": os.Mode, "local_sub_mode": os.LocalSubMode,
		"local_server_url": os.LocalServerURL, "local_secret_set": os.LocalSecretEnc != "",
		"listen_http_port": os.LocalHTTPPort, "listen_dns_port": os.LocalDNSPort,
		"public_server": os.PublicServer,
		"custom_kind":   os.CustomKind, "custom_server_url": os.CustomServerURL,
		"custom_secret_set":   os.CustomSecretEnc != "",
		"config_default_mode": s.cfg.OOB.Mode,
	})
}

type setOOBReq struct {
	Mode            string `json:"mode"`
	LocalSubMode    string `json:"local_sub_mode"`
	LocalServerURL  string `json:"local_server_url"`
	LocalSecret     string `json:"local_secret"` // 留空保持已有
	LocalHTTPPort   int    `json:"listen_http_port"`
	LocalDNSPort    int    `json:"listen_dns_port"`
	PublicServer    string `json:"public_server"`
	CustomKind      string `json:"custom_kind"`
	CustomServerURL string `json:"custom_server_url"`
	CustomSecret    string `json:"custom_secret"` // 留空保持已有
}

func (s *Server) handleSettingsOOBSave(w http.ResponseWriter, r *http.Request) {
	var req setOOBReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "auto", "local", "public", "custom", "off", "":
	default:
		writeErr(w, 400, fmt.Errorf("mode 仅支持 auto|local|public|custom|off"))
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.CustomKind)) {
	case "interactsh", "dnslog", "webhook", "":
	default:
		writeErr(w, 400, fmt.Errorf("custom_kind 仅支持 interactsh|dnslog|webhook"))
		return
	}
	os := s.loadOOBSettings()
	os.Mode, os.LocalSubMode = strings.TrimSpace(req.Mode), strings.TrimSpace(req.LocalSubMode)
	os.LocalServerURL, os.PublicServer = strings.TrimSpace(req.LocalServerURL), strings.TrimSpace(req.PublicServer)
	os.CustomKind, os.CustomServerURL = strings.TrimSpace(req.CustomKind), strings.TrimSpace(req.CustomServerURL)
	if req.LocalHTTPPort > 0 {
		os.LocalHTTPPort = req.LocalHTTPPort
	}
	if req.LocalDNSPort != 0 {
		os.LocalDNSPort = req.LocalDNSPort
	}
	keep := func(old string, nv string) (string, error) {
		if strings.TrimSpace(nv) == "" {
			return old, nil
		}
		return crypto.Encrypt(s.encKey(), strings.TrimSpace(nv))
	}
	var err error
	if os.LocalSecretEnc, err = keep(os.LocalSecretEnc, req.LocalSecret); err != nil {
		writeErr(w, 500, err)
		return
	}
	if os.CustomSecretEnc, err = keep(os.CustomSecretEnc, req.CustomSecret); err != nil {
		writeErr(w, 500, err)
		return
	}
	raw, _ := json.Marshal(os)
	_ = s.st.SaveSetting("oob", raw)
	// 热生效：settings 覆盖 config.json，正在运行/后续项目的 oob_check 立即使用新配置
	s.orch.OOBApply(s.oobConfigFrom(os, s.cfg.OOB))
	log.Printf("[settings] OOB 通道已保存并热生效: mode=%s custom_kind=%s", os.Mode, os.CustomKind)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleSettingsOOBTest 连通性测试：用表单值（secret 留空回读已存）起临时通道自检后回收。
func (s *Server) handleSettingsOOBTest(w http.ResponseWriter, r *http.Request) {
	var req setOOBReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	os := s.loadOOBSettings()
	if strings.TrimSpace(req.Mode) != "" {
		os.Mode = strings.TrimSpace(req.Mode)
	}
	if strings.TrimSpace(req.LocalSubMode) != "" {
		os.LocalSubMode = strings.TrimSpace(req.LocalSubMode)
	}
	if strings.TrimSpace(req.LocalServerURL) != "" {
		os.LocalServerURL = strings.TrimSpace(req.LocalServerURL)
	}
	if req.LocalHTTPPort > 0 {
		os.LocalHTTPPort = req.LocalHTTPPort
	}
	if req.LocalDNSPort != 0 {
		os.LocalDNSPort = req.LocalDNSPort
	}
	if strings.TrimSpace(req.PublicServer) != "" {
		os.PublicServer = strings.TrimSpace(req.PublicServer)
	}
	if strings.TrimSpace(req.CustomKind) != "" {
		os.CustomKind = strings.TrimSpace(req.CustomKind)
	}
	if strings.TrimSpace(req.CustomServerURL) != "" {
		os.CustomServerURL = strings.TrimSpace(req.CustomServerURL)
	}
	keepTest := func(oldEnc string, nv string) string {
		if strings.TrimSpace(nv) != "" {
			enc, e := crypto.Encrypt(s.encKey(), strings.TrimSpace(nv))
			if e == nil {
				return enc
			}
		}
		return oldEnc
	}
	os.LocalSecretEnc = keepTest(os.LocalSecretEnc, req.LocalSecret)
	os.CustomSecretEnc = keepTest(os.CustomSecretEnc, req.CustomSecret)
	writeJSON(w, 200, s.orch.OOBSelfTest(s.oobConfigFrom(os, s.cfg.OOB)))
}

// restoreOOBSettings 启动恢复：settings 桶的 OOB 配置覆盖 config.json（New 时调用）。
func (s *Server) restoreOOBSettings() {
	os := s.loadOOBSettings()
	if strings.TrimSpace(os.Mode) == "" {
		return
	}
	s.orch.OOBApply(s.oobConfigFrom(os, s.cfg.OOB))
	log.Printf("[settings] OOB 通道设置已恢复: mode=%s", os.Mode)
}

// ---------- 多模型管理 ----------

type modelCfg struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Protocol  string `json:"protocol"`
	BaseURL   string `json:"base_url"`
	Model     string `json:"model"`
	APIKeyEnc string `json:"api_key_enc"`
}

func (s *Server) loadModels() []modelCfg {
	raw, ok := s.st.GetSetting("models")
	if !ok {
		return nil
	}
	var out []modelCfg
	if json.Unmarshal(raw, &out) == nil {
		return out
	}
	return nil
}

func (s *Server) saveModels(ms []modelCfg) {
	raw, _ := json.Marshal(ms)
	_ = s.st.SaveSetting("models", raw)
}

// applyModels 重建客户端注册表并热应用。
func (s *Server) applyModels(def string) {
	ms := s.loadModels()
	clients := map[string]llm.Client{}
	names := map[string]string{}
	for _, m := range ms {
		key, _ := crypto.Decrypt(s.cryptKey, m.APIKeyEnc)
		if strings.EqualFold(m.Protocol, "anthropic") {
			clients[m.ID] = llm.NewAnthropic(m.BaseURL, key)
		} else {
			clients[m.ID] = llm.NewOpenAI(m.BaseURL, key)
		}
		names[m.ID] = m.Model
	}
	if def == "" {
		for _, m := range ms {
			def = m.ID
			break
		}
	}
	s.orch.SetModels(clients, names, def)
}

func (s *Server) handleModelsGet(w http.ResponseWriter, _ *http.Request) {
	ms := s.loadModels()
	type view struct {
		ID        string `json:"id"`
		Label     string `json:"label"`
		Protocol  string `json:"protocol"`
		BaseURL   string `json:"base_url"`
		Model     string `json:"model"`
		APIKeySet bool   `json:"api_key_set"`
	}
	out := []view{}
	for _, m := range ms {
		out = append(out, view{m.ID, m.Label, m.Protocol, m.BaseURL, m.Model, m.APIKeyEnc != ""})
	}
	raw, _ := s.st.GetSetting("default_model")
	def := string(raw)
	writeJSON(w, 200, map[string]any{"models": out, "default": def})
}

type modelReq struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Protocol string `json:"protocol"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	APIKey   string `json:"api_key"` // 留空保持旧 Key
	Default  bool   `json:"default"`
}

func (s *Server) handleModelsSave(w http.ResponseWriter, r *http.Request) {
	var req modelReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.BaseURL == "" || req.Model == "" {
		writeErr(w, 400, fmt.Errorf("base_url 与 model 必填"))
		return
	}
	if req.Protocol == "" {
		req.Protocol = "openai"
	}
	ms := s.loadModels()
	var target *modelCfg
	for i := range ms {
		if ms[i].ID == req.ID {
			target = &ms[i]
			break
		}
	}
	if target == nil {
		ms = append(ms, modelCfg{ID: fmt.Sprintf("m%d", time.Now().UnixNano()), Label: req.Label, Protocol: req.Protocol, BaseURL: req.BaseURL, Model: req.Model})
		target = &ms[len(ms)-1]
	}
	target.Label, target.Protocol, target.BaseURL, target.Model = req.Label, req.Protocol, req.BaseURL, req.Model
	if strings.TrimSpace(req.APIKey) != "" {
		enc, err := crypto.Encrypt(s.cryptKey, strings.TrimSpace(req.APIKey))
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		target.APIKeyEnc = enc
	}
	s.saveModels(ms)
	def := ""
	if raw, ok := s.st.GetSetting("default_model"); ok {
		def = string(raw)
	}
	if req.Default || def == "" {
		def = target.ID
		_ = s.st.SaveSetting("default_model", []byte(def))
	}
	s.applyModels(def)
	log.Printf("[settings] 模型已保存: %s %s/%s 默认=%s", target.Label, target.Protocol, target.Model, def)
	writeJSON(w, 200, map[string]any{"ok": true, "default": def})
}

func (s *Server) handleModelsDelete(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	ms := s.loadModels()
	out := ms[:0]
	for _, m := range ms {
		if m.ID != id {
			out = append(out, m)
		}
	}
	s.saveModels(out)
	def := ""
	if raw, ok := s.st.GetSetting("default_model"); ok {
		def = string(raw)
	}
	if def == id {
		def = ""
		_ = s.st.SaveSetting("default_model", []byte(""))
	}
	s.applyModels(def)
	writeJSON(w, 200, map[string]any{"ok": true})
}

type priceReq struct {
	In  float64 `json:"in"`
	Out float64 `json:"out"`
}

func (s *Server) handlePrice(w http.ResponseWriter, r *http.Request) {
	var req priceReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	raw, _ := json.Marshal(req)
	_ = s.st.SaveSetting("pricing", raw)
	s.cfg.PricePer1MInput, s.cfg.PricePer1MOutput = req.In, req.Out
	log.Printf("[settings] 单价更新: in=%.2f out=%.2f $/1M", req.In, req.Out)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// backfillPOC v5.3.6：POC 证据回填（展示层兜底，只读不改库）。模型未提供 poc 的发现：
// 从命令类证据中挑选复现性记录——资格：Type=command/hexstrike、Input 含 URL 字面量(://)与
// 请求工具特征（curl/wget/httpx/nc）、排除工作区操作（echo/cat/grep 起手）与被拦/被拒记录、
// Output 非 HTTP 工具类命令需含响应特征。每条发现 ≤2 组：优先本阶段（e.Stage=f.Stage）最新，
// 不足再全局最新补足——实证修正：初版仅按 http 子串过滤，曾把工作区 grep/报告追加命令回填给
// 全部发现（同一对垃圾 POC 刷满页面）。
func backfillPOC(findings []*store.Finding, evidence []*store.EvidenceRecord) {
	isWSOp := func(in string) bool {
		t := strings.TrimSpace(in)
		for _, kw := range []string{"echo ", "cat >>", "grep -r", "grep -rl", "ls ", "find .", "report.md", "deliverables/"} {
			if strings.HasPrefix(t, kw) || strings.Contains(t, "&& "+kw) {
				return true
			}
		}
		return false
	}
	qualifies := func(e *store.EvidenceRecord) bool {
		if e.Type != "command" && e.Type != "hexstrike" {
			return false
		}
		in := strings.ToLower(strings.TrimSpace(e.Input))
		// v5.3.7 收紧：起手必须是请求工具调用（curl/wget/python/httpx/nc）——
		// 复合命令（cd…; { echo…; grep…} / 报告追加）内嵌 URL 子串不算复现请求（两轮实证）。
		tool := false
		for _, pre := range []string{"curl", "wget", "python", "httpx", "nc "} {
			if strings.HasPrefix(in, pre) {
				tool = true
				break
			}
		}
		if !tool {
			return false
		}
		if isWSOp(e.Input) {
			return false // 工作区操作命令（echo/cat/grep/报告追加）不是复现请求
		}
		if strings.Contains(e.Output, "被治理门拦截") || strings.Contains(e.Output, "人工拒绝") {
			return false
		}
		if strings.TrimSpace(e.Output) == "" {
			return false
		}
		return true
	}
	var cands []*store.EvidenceRecord
	for _, e := range evidence { // ListEvidence 时间升序 → 末尾最新
		if qualifies(e) {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return
	}
	take := func(f *store.Finding, stageOnly bool) int {
		n := 0
		for i := len(cands) - 1; i >= 0 && n < 2; i-- {
			e := cands[i]
			if stageOnly && e.Stage != f.Stage {
				continue
			}
			f.POC = append(f.POC, store.FindingPOC{Request: e.Input, Response: e.Output, Backfilled: true})
			n++
		}
		return n
	}
	for _, f := range findings {
		if len(f.POC) > 0 {
			continue // 模型原始 POC 优先
		}
		if n := take(f, true); n < 2 {
			take(f, false)
		}
	}
}
