package engine

// v8.5.0 G3/P2-10 surface 方法账收口门——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G3。
// 多目标项目 s4/s8 收口校验 surface.json 五维方法账：文件缺失或缺维（unknown）即拦截，
// 分母必须机器产出——模型不可借「未枚举所以无面可测」绕过广度对账。
// 裁定口径：引擎对账 surface.json（由 surface_recon.py 解析器产出，智能体按指令运行），
// 引擎不做 python 进程调用——保持门纯确定性、测试可注入。

import (
	"encoding/json"
	"fmt"
	"strings"

	"jiutouniao/internal/store"
)

// surfaceGateIssues surface 方法账缺口（挂 s4/s8，多目标项目生效）。
func (o *Orchestrator) surfaceGateIssues(p *store.Project, stageID string) []string {
	targets := splitProjectTargets(p)
	if len(targets) < 2 {
		return nil // 单目标项目由 C27/coverageGate 兜底
	}
	raw, err := o.exec.ReadFile(p.ID, "surface.json")
	if err != nil || strings.TrimSpace(raw) == "" {
		return []string{fmt.Sprintf(
			"v8.5.0 surface 方法账缺失（G3/P2-10）：分母必须机器产出——运行 python3 tools-extra/surface_recon.py --evidence-dir evidence --out surface.json 生成五维方法账（dns/ports/paths/params/js_api）后重收口；未枚举的维度会记 unknown 格，直接进缺口矩阵")}
	}
	var doc struct {
		Version    string `json:"version"`
		Dimensions map[string]struct {
			Method  string   `json:"method"`
			Unknown bool     `json:"unknown"`
			Sources []string `json:"source_files"`
		} `json:"dimensions"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Dimensions) == 0 {
		return []string{"v8.5.0 surface 方法账不可解析（G3/P2-10）——请用 tools-extra/surface_recon.py 重新生成 surface.json"}
	}
	// v8.5.0 终审 I-1：五维 key 白名单逐一必在（缺 key=模型只写健康维的绕过面），且非
	// unknown 维的 source_files 至少一项须真实存在于工作区 evidence——防手写 surface.json
	// 伪造「已枚举」叙述（分母必须机器产出+可回溯）。
	var unknown []string
	for _, dim := range surfaceDimensions {
		d, ok := doc.Dimensions[dim]
		if !ok || d.Unknown || strings.TrimSpace(d.Method) == "" || d.Method == "unknown" {
			unknown = append(unknown, dim)
			continue
		}
		if len(d.Sources) == 0 {
			unknown = append(unknown, dim)
			continue
		}
		evidenceOK := false
		for _, src := range d.Sources {
			for _, dir := range []string{"evidence/", ""} {
				if _, err := o.exec.ReadFile(p.ID, dir+strings.TrimPrefix(src, "evidence/")); err == nil {
					evidenceOK = true
					break
				}
			}
			if evidenceOK {
				break
			}
		}
		if !evidenceOK {
			unknown = append(unknown, dim)
		}
	}
	if len(unknown) > 0 {
		return []string{fmt.Sprintf(
			"v8.5.0 surface 方法账缺维（G3/P2-10）：%s 无枚举方法证据或证据文件不可回溯——没有方法不等于没有东西，请补对应维度侦察（subfinder/nmap/ffuf/arjun/JS 抓取）并用 tools-extra/surface_recon.py 重新生成 surface.json 后收口",
			strings.Join(unknown, "、"))}
	}
	return nil
}

// surfaceDimensions v8.5.0 终审 I-1：五维白名单（与 surface_recon.py DIMENSIONS 同源）。
var surfaceDimensions = []string{"dns", "ports", "paths", "params", "js_api"}
