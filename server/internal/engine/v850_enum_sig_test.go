package engine

// v8.5.0 S2/P3-17 循环检测枚举豁免测试——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §二 S2。
// 行为变更（计划内）：枚举工具的词表/目标列表路径以稳定哈希入签名——换字典/换目标列表的
// 合法批量枚举不再被并签名（旧行为：产物文件名数字后缀被 #n# 泛化吞掉，反循环反噬广度）。

import (
	"fmt"
	"strings"
	"testing"

	"jiutouniao/internal/llm"
)

func v850Sig(cmd string) string {
	return monitorSignature(llm.ToolCall{Name: "run_command", Arguments: `{"command":"` + cmd + `"}`})
}

// TestV850EnumSignatureWordlistHash 换词表→不同签名（数字路径形态也必须区分）；
// 同词表换产物→同签名（仍计空转）。
func TestV850EnumSignatureWordlistHash(t *testing.T) {
	// 数字后缀词表——旧行为 sigNumRe 把 1/2 泛化为 #n#，两把字典并成同一签名
	a := v850Sig(`ffuf -u http://t.example/FUZZ -w /wl/dict1.txt -o evidence/ffuf-out1.json`)
	b := v850Sig(`ffuf -u http://t.example/FUZZ -w /wl/dict2.txt -o evidence/ffuf-out2.json`)
	c := v850Sig(`ffuf -u http://t.example/FUZZ -w /wl/dict1.txt -o evidence/ffuf-out3.json`)
	if a == b {
		t.Fatalf("不同词表的枚举应产生不同签名（豁免并签名）:\n%s\n%s", a, b)
	}
	if a != c {
		t.Fatalf("同词表重复枚举应产生同签名（空转仍计数）:\n%s\n%s", a, c)
	}
	// nuclei 目标列表同理
	n1 := v850Sig(`nuclei -l /lists/targets1.txt -t cves/ -o evidence/nuc1.json`)
	n2 := v850Sig(`nuclei -l /lists/targets2.txt -t cves/ -o evidence/nuc2.json`)
	if n1 == n2 {
		t.Fatalf("不同目标列表应产生不同签名: %s", n1)
	}
	// 非枚举命令不受影响：数字泛化保持原行为
	p1 := v850Sig(`curl http://t.example/?i=1`)
	p2 := v850Sig(`curl http://t.example/?i=2`)
	if p1 != p2 {
		t.Fatalf("非枚举命令的数字泛化应保持: %s", p1)
	}
}

// TestV850EnumHashDigitImmune v8.5.0 S2 加固：#wl:…# 标记内不得残留数字——哈希先于
// sigNumRe 执行，数字会被泛化为 #n#，仅数字位不同的两个词表哈希会重新并签名。
func TestV850EnumHashDigitImmune(t *testing.T) {
	for i := 0; i < 200; i++ {
		cmd := `ffuf -u http://t/FUZZ -w /wl/dict` + fmt.Sprintf("%d", i) + `.txt -o evidence/o.json`
		sig := v850Sig(cmd)
		start := strings.Index(sig, "#wl:")
		if start < 0 {
			t.Fatalf("枚举命令应产生 #wl: 标记: %s", sig)
		}
		end := strings.Index(sig[start+4:], "#")
		if end < 0 {
			t.Fatalf("标记未闭合: %s", sig)
		}
		end += start + 4
		for _, r := range sig[start+4 : end] {
			if r >= '0' && r <= '9' {
				t.Fatalf("标记内残留数字（sigNumRe 会吞掉哈希数字位）: %s ← %s", sig, cmd)
			}
		}
	}
	// 助记性质：fnvLetters 输出全部落在 g-p（无数字无 hex 前段字母冲突）
	for i := 0; i < 50; i++ {
		h := fnvLetters(fmt.Sprintf("/wl/dict%d.txt", i))
		for _, r := range h {
			if (r < 'g' || r > 'p') && (r < 'q' || r > 'v') {
				t.Fatalf("fnvLetters 输出越界: %q", h)
			}
		}
	}
}
