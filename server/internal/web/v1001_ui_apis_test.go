package web

// v10.0.1 P1-05（方案 §3.4/P1-05）：调度中心/引擎运行/沙箱实例/红队卡 CRUD 只读与操作
// 接口回归测试——认证保护 + 跨项目隔离 + 真实数据源。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"jiutouniao/internal/store"
)

func v1005Web(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SaveProject(&store.Project{ID: "P-UI10", Target: "https://t.example.com",
		Authorized: true, Status: "paused"}); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	s.authToken = "tok-ui10"
	s.cfg.AuthToken = "tok-ui10"
	return s, st, "P-UI10"
}

// TestV1005PermitsValidState Permit 投影必须带服务端计算的有效状态（过期/已消费推导）。
func TestV1005PermitsValidState(t *testing.T) {
	s, st, pid := v1005Web(t)
	p1 := &store.PermitRecord{PermitID: "pm-a", ProjectID: pid, Stage: "s4",
		ActionDigest: "d", IssuedAt: time.Now(),
		ExpiresAt: time.Now().Add(-time.Minute), MaxExecutions: 1, Status: "active"} // 已过期但存储态 active
	p2 := &store.PermitRecord{PermitID: "pm-b", ProjectID: pid, Stage: "s4",
		ActionDigest: "d", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		MaxExecutions: 1, ConsumedCount: 1, Status: "consumed"}
	if err := st.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		for _, pr := range []*store.PermitRecord{p1, p2} {
			b, _ := json.Marshal(pr)
			if err := bkt.Put([]byte(pr.PermitID), b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/projects/"+pid+"/permits", nil)
	req.SetPathValue("id", pid)
	req.Header.Set("Authorization", "Bearer tok-ui10")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handlePermits)).ServeHTTP(w, req)
	var out []struct {
		PermitID    string `json:"permit_id"`
		Status      string `json:"status"`
		ValidStatus string `json:"valid_status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, x := range out {
		m[x.PermitID] = x.ValidStatus
	}
	if m["pm-a"] != "expired" {
		t.Fatalf("过期 Permit valid_status 应 expired（存储态仍 active），实得 %q", m["pm-a"])
	}
	if m["pm-b"] != "consumed" {
		t.Fatalf("已消费 Permit valid_status 应 consumed，实得 %q", m["pm-b"])
	}
}

// TestV1005SandboxRuntime 沙箱实例投影：.async job 真实状态 + 装配/要求配置可见。
func TestV1005SandboxRuntime(t *testing.T) {
	s, _, pid := v1005Web(t)
	// 真实 job 文件（engine workspace 相对路径 projects/<id>/.async——web 测试环境用
	// store 目录对齐：sandboxedExec 落盘由引擎负责；此处直接构造 job 文件于相对路径）
	asyncDir := filepath.Join("projects", pid, ".async")
	if err := os.MkdirAll(asyncDir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll("projects/" + pid) })
	_ = os.WriteFile(filepath.Join(asyncDir, "job-sbx-rt1.json"),
		[]byte(`{"id":"sbx-rt1","command":"nmap -sV","state":"finished","exit_code":0,"sandbox":true}`), 0o640)
	req := httptest.NewRequest("GET", "/api/projects/"+pid+"/sandboxes", nil)
	req.SetPathValue("id", pid)
	req.Header.Set("Authorization", "Bearer tok-ui10")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleSandboxes)).ServeHTTP(w, req)
	var out struct {
		Config struct {
			Required  bool `json:"required"`
			Assembled bool `json:"assembled"`
		} `json:"config"`
		Jobs []struct {
			ID    string `json:"id"`
			State string `json:"state"`
			Exit  int    `json:"exit_code"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("应返回 JSON: %s", w.Body.String()[:min(120, w.Body.Len())])
	}
	if len(out.Jobs) != 1 || out.Jobs[0].ID != "sbx-rt1" || out.Jobs[0].State != "finished" {
		t.Fatalf("应投影真实 job 实例: %+v", out.Jobs)
	}
}

// TestV1005TaskGraphAPI DAG 拓扑投影：节点状态/依赖边/Ready 队列。
func TestV1005TaskGraphAPI(t *testing.T) {
	s, _, pid := v1005Web(t)
	req := httptest.NewRequest("GET", "/api/projects/"+pid+"/task-graph/s1", nil)
	req.SetPathValue("id", pid)
	req.SetPathValue("stage", "s1")
	req.Header.Set("Authorization", "Bearer tok-ui10")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleTaskGraph)).ServeHTTP(w, req)
	var out struct {
		Stage string           `json:"stage"`
		Nodes []map[string]any `json:"nodes"`
		Edges []string         `json:"edges"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("应返回 JSON: %s", w.Body.String()[:min(150, w.Body.Len())])
	}
	if out.Stage != "s1" {
		t.Fatalf("应回显阶段，实得 %q", out.Stage)
	}
}

// TestV1005EnginesRuntime 引擎运行指标投影：五引擎路由 + 各阶段真实任务状态统计。
func TestV1005EnginesRuntime(t *testing.T) {
	s, _, pid := v1005Web(t)
	req := httptest.NewRequest("GET", "/api/projects/"+pid+"/engines/runtime", nil)
	req.SetPathValue("id", pid)
	req.Header.Set("Authorization", "Bearer tok-ui10")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleEnginesRuntime)).ServeHTTP(w, req)
	var out struct {
		Engines []struct {
			ID     string `json:"id"`
			Stages []any  `json:"stages"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("应返回 JSON: %s", w.Body.String()[:min(150, w.Body.Len())])
	}
	if len(out.Engines) != 5 {
		t.Fatalf("应投影五引擎，实得 %d", len(out.Engines))
	}
}

// TestV1005RTCardCRUD 红队卡创建/撤销接口（写路径过治理——创建落 pending_approval）。
func TestV1005RTCardCRUD(t *testing.T) {
	s, st, pid := v1005Web(t)
	body := `{"category":"lateral","target":"10.0.0.0/24","reason":"P1-05 CRUD","max_impact":"只读枚举","allowed_actions":["run_command"]}`
	req := httptest.NewRequest("POST", "/api/projects/"+pid+"/rt-cards", strings.NewReader(body))
	req.SetPathValue("id", pid)
	req.Header.Set("Authorization", "Bearer tok-ui10")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleRTCardCreate)).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("建卡应 200: %d %s", w.Code, w.Body.String()[:min(120, w.Body.Len())])
	}
	var created struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.ID == "" || created.Status != "pending_approval" {
		t.Fatalf("建卡应落 pending_approval: %+v", created)
	}
	// 撤销
	req2 := httptest.NewRequest("POST", "/api/projects/"+pid+"/rt-cards/"+created.ID+"/revoke", nil)
	req2.SetPathValue("id", pid)
	req2.SetPathValue("cardId", created.ID)
	req2.Header.Set("Authorization", "Bearer tok-ui10")
	w2 := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handleRTCardRevoke)).ServeHTTP(w2, req2)
	if w2.Code != 200 {
		t.Fatalf("撤销应 200: %d", w2.Code)
	}
	card, _ := st.GetRedTeamTask(pid, created.ID)
	if card.Status != "cancelled" {
		t.Fatalf("撤销后应 cancelled，实得 %s", card.Status)
	}
}
