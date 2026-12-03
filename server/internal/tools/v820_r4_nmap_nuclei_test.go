package tools

import "testing"

// v8.2.0 R4（三视角审计·红队 A3）：nmap/nuclei 可执行扩展参数否决——
// --script/-sC 可加载含 os.execute 的 NSE（纯 L0 RCE 链）；nuclei -code 协议模板
// 可执行 shell。Ruling：此类"模板即代码"形态直接进 HighRisk（L2）——engine 档 L1
// 自动批准会使其绕过人工，L2 经 R1 同源特征库 fail-closed。正常侦察旗标不受影响。
func TestV820R4NmapNucleiScriptVeto(t *testing.T) {
	e := newTestExecutor(t)
	cases := map[string]string{
		"nmap -sV --script ~/e.nse 127.0.0.1":    L2High, // 原 L0：nmapWriteish 空表
		"nmap -sV --script http-title 127.0.0.1": L2High,
		"nmap -sV -sC 127.0.0.1":                 L2High, // -sC 默认脚本扫描
		"nmap -sV --script-args a=1 127.0.0.1":   L2High,
		"nuclei -list l.txt -code":               L2High, // 原 L1 自动批准：code 协议模板执行 shell
		"nuclei -list l.txt -t ~/e.yaml":         L2High, // 模板路径出工作区
		// 正常侦察不受影响
		"nmap -sV -p 80 127.0.0.1":    L0ReadOnly,
		"nmap -sV -oA scan 127.0.0.1": L0ReadOnly,
		"nmap -sn 192.168.1.0/24":     L0ReadOnly,
		"nuclei -list l.txt -rl 100":  L1Write, // medRisk 裸 nuclei：现状 L1（人工/裁决口径）不变
		"nuclei -list l.txt -t cves/": L1Write, // 工作区内模板目录不升 L2
	}
	for cmd, want := range cases {
		if got := e.ClassifyRisk(cmd); got != want {
			t.Errorf("%q: 期望 %s，实际 %s", cmd, want, got)
		}
	}
}
