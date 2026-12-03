package engine

import "testing"

// v8.2.0 S1（三视角审计·实战 C-1/D-1）：轮询类工具豁免回放拦截与签名循环检测——
// poll_subagents/oob_poll/request_user_input 参数逐字节相同是合法轮询形态，
// 第 3 次起被回放冻结会切断并行扇出结果回收与盲态 OOB 收取两条核心链路。
func TestV820S1PollToolsExemptFromReplay(t *testing.T) {
	mon := &execMonitor{}
	for i := 1; i <= 4; i++ {
		_, hit := mon.replayCheck("poll_subagents", "{}")
		if hit {
			t.Fatalf("poll_subagents 第 %d 次轮询不应回放拦截", i)
		}
	}
	for i := 1; i <= 4; i++ {
		if _, hit := mon.replayCheck("oob_poll", `{"case":"CASE-1"}`); hit {
			t.Fatalf("oob_poll 第 %d 次轮询不应回放拦截", i)
		}
	}
	if _, hit := mon.replayCheck("request_user_input", `{"question":"继续?"}`); hit {
		t.Fatal("request_user_input 不应回放拦截")
	}
	// 非豁免工具行为不变：第 3 次仍回放（回放命中依赖已登记的首结果）
	m2 := &execMonitor{}
	m2.replayCheck("run_command", "x")
	m2.replayRecord("run_command", "x", "result1")
	m2.replayCheck("run_command", "x")
	if _, hit := m2.replayCheck("run_command", "x"); !hit {
		t.Fatal("非豁免工具第 3 次仍应回放拦截")
	}
}

func TestV820S1PollToolsExemptFromMonitor(t *testing.T) {
	for _, name := range []string{"poll_subagents", "oob_poll", "request_user_input"} {
		if !monitorExemptTools[name] {
			t.Fatalf("%s 应加入 monitorExemptTools（签名窗口豁免）", name)
		}
		if !replayExemptTools[name] {
			t.Fatalf("%s 应加入 replayExemptTools（回放拦截豁免）", name)
		}
	}
}
