package engine

import (
	"os/exec"
	"io"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"jiutouniao/internal/config"
	"jiutouniao/internal/store"
)

// v8.3.0 C3（提速降本方案）：高频工具回执结构化——nuclei/httpx JSON 行解析为
// 「结论摘要 + 原始落盘指针」，上下文从原始噪声变结论+指针；fail-open（解析失败
// 原样透传）；guard.engine.receipt_structured=false 回退。摘要仍经 wrapResult
// untrusted 标签（R8 隔离不绕过）。

type receiptRow struct {
	Severity string
	ID       string
	Where    string
}

func (o *Orchestrator) structurizeReceipt(p *store.Project, command, out string) string {
	if out == "" || len(out) < 1024 {
		return out
	}
	if !config.FlagOrDefault(o.cfg.Engine.ReceiptStructured, true) {
		return out
	}
	// v8.3.4（ContextSlim 集成）：cslim 工具感知语义压缩——ffuf/gobuster/nmap/sqlmap/
	// semgrep/grep 等非 JSON 工具输出经 cslim compress --mode <映射> 压缩（anomaly
	// 100% 保留离群点——真命中不被通用截断淹没）；cslim 不可用/解析失败 fail-open。
	if config.FlagOrDefault(o.cfg.Engine.ReceiptCslim, true) && o.cslimPath != "" {
		if fields := strings.Fields(command); len(fields) > 0 {
			if mode := cslimModeFor(fields[0]); mode != "" {
				if slim := o.cslimCompress(p, command, out, mode); slim != "" {
					return slim
				}
			}
		}
	}
	tool := strings.Fields(command)
	if len(tool) == 0 {
		return out
	}
	var parse func(line string) (receiptRow, bool)
	switch tool[0] {
	case "nuclei":
		parse = parseNucleiLine
	case "httpx":
		parse = parseHTTPXLine
	default:
		return out
	}
	return o.summarizeJSONLines(p, tool[0], out, parse)
}

func parseNucleiLine(line string) (receiptRow, bool) {
	var v struct {
		MatcherStatus bool `json:"matcher-status"`
		TemplateID    string `json:"template-id"`
		Info          struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
		} `json:"info"`
		Host string `json:"host"`
	}
	if json.Unmarshal([]byte(line), &v) != nil || !v.MatcherStatus {
		return receiptRow{}, false
	}
	return receiptRow{Severity: v.Info.Severity, ID: v.TemplateID + " " + v.Info.Name, Where: v.Host}, true
}

func parseHTTPXLine(line string) (receiptRow, bool) {
	var v struct {
		URL      string   `json:"url"`
		Status   int      `json:"status_code"`
		Title    string   `json:"title"`
		Webserver string  `json:"webserver"`
		Tech     []string `json:"tech"`
	}
	if json.Unmarshal([]byte(line), &v) != nil || v.URL == "" {
		return receiptRow{}, false
	}
	sev := "info"
	if v.Status >= 500 {
		sev = "5xx"
	} else if v.Status >= 400 {
		sev = "4xx"
	}
	return receiptRow{Severity: sev, ID: fmt.Sprintf("%d %s", v.Status, v.Title), Where: v.URL}, true
}

func (o *Orchestrator) summarizeJSONLines(p *store.Project, tool, out string, parse func(string) (receiptRow, bool)) string {
	rows := make([]receiptRow, 0, 32)
	rawLines := strings.Split(out, "\n")
	parsed := 0
	for _, ln := range rawLines {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "{") {
			continue
		}
		parsed++
		if r, ok := parse(ln); ok {
			rows = append(rows, r)
		}
	}
	if parsed == 0 || len(rows) == 0 {
		return out // fail-open：非 JSON 行/零命中原样透传
	}
	// 原始输出整体落盘（指针保完整证据——结构化摘要不替代证据链）
	rel := fmt.Sprintf(".tool-output/receipt-%s-%d.txt", tool, time.Now().UnixNano())
	if _, werr := o.exec.WriteFile(p.ID, rel, out); werr != nil {
		return out // 落盘失败 fail-open
	}
	// 严重度聚合
	agg := map[string]int{}
	for _, r := range rows {
		agg[r.Severity]++
	}
	aggStr := ""
	order := []string{"critical", "high", "medium", "low", "info", "4xx", "5xx"}
	for i, k := range order {
		if agg[k] > 0 {
			if i > 0 && aggStr != "" {
				aggStr += " / "
			}
			aggStr += fmt.Sprintf("%s %d", k, agg[k])
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "🧾 [%s 结构化回执] 命中 %d 条（%s）：\n", tool, len(rows), aggStr)
	for i, r := range rows {
		if i >= 20 {
			fmt.Fprintf(&b, "- …（其余 %d 条见落盘文件）\n", len(rows)-20)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s @ %s\n", r.Severity, truncateRunes(r.ID, 120), truncateRunes(r.Where, 120))
	}
	fmt.Fprintf(&b, "📄 原始输出已落盘: %s（%d 行；结构化摘要不替代证据，grep/read_file 该文件取原文）", rel, len(rawLines))
	return b.String()
}

// cslimModeFor v8.3.4：工具名→cslim compress --mode 映射（空=不调 cslim）。
// ContextSlim 实测：anomaly 聚类 100% 保留离群点（ffuf 799KB→19KB，真命中不淹没）。
var cslimModeMap = map[string]string{
	"ffuf": "anomaly", "gobuster": "anomaly", "dirsearch": "anomaly", "feroxbuster": "anomaly",
	"nmap": "nmap", "naabu": "nmap",
	"sqlmap": "sqlmap",
	"semgrep": "sast", "bandit": "sast", "trivy": "sast",
	"grep": "grep", "rg": "grep",
	"pytest": "testlog", "jest": "testlog",
}

func cslimModeFor(tool string) string {
	if m, ok := cslimModeMap[tool]; ok {
		return m
	}
	return ""
}

// cslimCompress v8.3.4：经 cslim CLI 压缩工具输出——stdin 管道传原始文本，
// stdout 取压缩摘要；原始输出落 .tool-output/（证据保全与 C3 同口径）；
// cslim 不可用/超时/解析失败 → 返回空（fail-open 回退既有 TruncateSmart）。
func (o *Orchestrator) cslimCompress(p *store.Project, command, out, mode string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.cslimPath, "compress", "--mode", mode, "--input", "-")
	cmd.Stdin = strings.NewReader(out)
	var stdout strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil || stdout.Len() == 0 {
		return "" // fail-open
	}
	rel := fmt.Sprintf(".tool-output/receipt-cslim-%s-%d.txt", mode, time.Now().UnixNano())
	if _, werr := o.exec.WriteFile(p.ID, rel, out); werr == nil {
		stdout.WriteString(fmt.Sprintf("\n📄 原始输出已落盘: %s（cslim %s 模式压缩，grep/read_file 取原文）", rel, mode))
	}
	return stdout.String()
}

// SetCslimPath v8.3.4：cslim CLI 路径注入（main.go 从 PATH 探测）。
func (o *Orchestrator) SetCslimPath(path string) { o.cslimPath = path }
