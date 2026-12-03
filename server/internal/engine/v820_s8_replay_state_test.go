package engine

import (
	"testing"

	"jiutouniao/internal/llm"
	"jiutouniao/internal/store"
)

// v8.2.0 S8（三视角审计·实战 C-2）：回放键绑定状态演化——read_file 同路径重读已修改
// 文件视为新调用（mtime 入键）；install_tool/http_request 加入回放豁免
// （装好工具重试/修复后重发是渗透标准动作）。
func TestV820S8ReadFileReplayMtime(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-S8", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	if _, err := o.exec.WriteFile(p.ID, "note.md", "content1"); err != nil {
		t.Fatal(err)
	}
	tc := llm.ToolCall{Name: "read_file", ID: "1", Arguments: `{"path":"note.md"}`}
	mon := &execMonitor{}
	k1 := o.replayKeyFor(p, tc)
	mon.replayCheck("read_file", k1)
	mon.replayRecord("read_file", k1, "content1")
	mon.replayCheck("read_file", k1)
	// 文件被修改：mtime 变化 → 新键 → 原样重读不再回放旧内容
	if _, err := o.exec.WriteFile(p.ID, "note.md", "content2"); err != nil {
		t.Fatal(err)
	}
	k2 := o.replayKeyFor(p, tc)
	if k1 == k2 {
		t.Fatal("文件 mtime 变化后回放键必须不同")
	}
	if _, hit := mon.replayCheck("read_file", k2); hit {
		t.Fatal("文件已修改，原样重读不得回放旧结果")
	}
	// 未再变化：新键上第 3 次同参调用仍回放（去重语义保留）
	mon.replayRecord("read_file", k2, "content2")
	mon.replayCheck("read_file", k2)
	if _, hit2 := mon.replayCheck("read_file", k2); !hit2 {
		t.Fatal("未变化文件第 3 次同参重读仍应回放（去重语义不变）")
	}
}

func TestV820S8ReplayExemptions(t *testing.T) {
	if !replayExemptTools["install_tool"] {
		t.Fatal("install_tool 应豁免回放（瞬时失败重试是标准动作）")
	}
	if !replayExemptTools["http_request"] {
		t.Fatal("http_request 应豁免回放（重登录后重发同请求）")
	}
}
