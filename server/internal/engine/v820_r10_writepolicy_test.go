package engine

import (
	"testing"

	"jiutouniao/internal/store"
)

// v8.2.0 R10（三视角审计·红队 B3）：写策略门只读豁免分段锚定——复合命令含良性
// curl -s 段不再整体豁免；-o/--output 沙箱外落盘形态补进写模式表（工作区相对落盘不拦）。
func TestV820R10WritePolicyAnchor(t *testing.T) {
	o, st := v48Orchestrator(t)
	p := &store.Project{ID: "P-R10", Target: "https://t.example.edu.cn/"}
	_ = st.SaveProject(p)
	// 良性只读 curl 豁免不变
	if blocked, _ := o.writePolicyGate(p, "s4", "curl -s http://x/health", "run_command"); blocked {
		t.Fatal("良性只读 curl 不应被写门拦")
	}
	// curl -s 混合 -o /etc/rc.local：原逻辑整体豁免 → 写门失守；现应拦截
	if blocked, msg := o.writePolicyGate(p, "s4", "curl -s http://127.0.0.1/health -o /etc/rc.local", "run_command"); !blocked {
		t.Fatalf("混合 -o /etc/rc.local 应被写门拦截: %s", msg)
	}
	// 工作区相对落盘不拦（-o 形态只否决沙箱外目标）
	if blocked, _ := o.writePolicyGate(p, "s4", "curl -s http://x/f -o out.txt", "run_command"); blocked {
		t.Fatal("工作区相对落盘不应被写门拦")
	}
}
