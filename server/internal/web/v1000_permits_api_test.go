package web

// v10.0.0 WEB UI（方案 01-WEB-UI-V1.0 UI-06）：Permit 状态只读投影接口回归测试——
// 认证保护 + 跨项目隔离 + 签发/时效/消费状态可见（审批通过≠已签发≠已消费语义贯通）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"jiutouniao/internal/store"
)

func TestV1000PermitsAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exp := time.Now().Add(5 * time.Minute)
	p1 := &store.PermitRecord{PermitID: "pm-100", ProjectID: "P-PM", Stage: "s4",
		ApprovalID: "ap-1", ActionDigest: "d1", Risk: "L1",
		IssuedAt: time.Now(), ExpiresAt: exp, MaxExecutions: 1, Status: "active"}
	p2 := &store.PermitRecord{PermitID: "pm-101", ProjectID: "P-PM", Stage: "s4",
		ApprovalID: "ap-2", ActionDigest: "d2", Risk: "L2",
		IssuedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-time.Minute),
		MaxExecutions: 1, ConsumedCount: 1, Status: "consumed"}
	p3 := &store.PermitRecord{PermitID: "pm-999", ProjectID: "P-OTHER", Stage: "s4",
		ActionDigest: "d3", IssuedAt: time.Now(), ExpiresAt: exp, MaxExecutions: 1, Status: "active"}
	// 直写桶：签发时间可控（IssuedAt 排序断言）
	if err := st.DB().Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket([]byte("permits"))
		for _, pr := range []*store.PermitRecord{p1, p2, p3} {
			b, jerr := json.Marshal(pr)
			if jerr != nil {
				return jerr
			}
			if err := bkt.Put([]byte(pr.PermitID), b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, sessions: newSessionStore(), captchas: newCaptchaStore(), cfg: cfgForC1()}
	s.authToken = "tok-pm"
	s.cfg.AuthToken = "tok-pm"

	req := httptest.NewRequest("GET", "/api/projects/P-PM/permits", nil)
	req.SetPathValue("id", "P-PM")
	req.Header.Set("Authorization", "Bearer tok-pm")
	w := httptest.NewRecorder()
	s.withAuth(http.HandlerFunc(s.handlePermits)).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("应 200，实际 %d", w.Code)
	}
	var out []struct {
		PermitID     string `json:"permit_id"`
		Status       string `json:"status"`
		ActionDigest string `json:"action_digest"`
		Consumed     int    `json:"consumed_count"`
		MaxExec      int    `json:"max_executions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("P-PM 应返回 2 条（跨项目隔离），实得 %d", len(out))
	}
	// 签发序倒序：最新 pm-100 在前
	if out[0].PermitID != "pm-100" || out[0].Status != "active" {
		t.Fatalf("最新签发应为 pm-100 active，实得 %+v", out[0])
	}
	if out[1].PermitID != "pm-101" || out[1].Status != "consumed" || out[1].Consumed != 1 {
		t.Fatalf("已消费许可应带消费状态，实得 %+v", out[1])
	}
}
