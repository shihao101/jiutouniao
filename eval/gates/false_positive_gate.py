# -*- coding: utf-8 -*-
"""v9.0.0 离线门：误报回归集（方案《九头鸟智能体深度优化改造方案》§13 v9.0 行/§12.3 反误报评测）。
对 findings.json 离线复验确证发现的证据结构完整性：
  ①零结构确证——确证 finding 无 claims/poc/refutations/preconditions 任一结构化证据形态
    （工具告警直接确证形态：有告警输出无实测交互；与引擎 P0-05 证据门/反证门同口径双保险）；
  ②告警词确证——title/detail 含扫描器告警/版本命中/指纹特征词且 confidence=确证 而无
    refutations（替代解释未排除，§1.2：工具告警、版本命中或请求异常都不能单独作为确证依据）。
发现来源字段 source 非实测（tool_alert/version_match/anomaly）且确证 → 拦（引擎应已降级，
存量数据离线复检）。"""
import json, os, re, sys

TOOL_ALERT_RE = re.compile(
    r"(nuclei|xray|awvs|nessus|扫描器|工具告警|版本命中|指纹匹配|签名命中|payload 命中|告警输出)", re.I)

def _has_structured_evidence(f):
    if f.get("claims"):
        return True
    if f.get("poc"):
        return True
    if f.get("refutations"):
        return True
    if f.get("preconditions"):
        return True
    if (f.get("detail") or "").lower().find("evidence/") >= 0:
        return True
    return False

def run(proj):
    issues = []
    fpath = os.path.join(proj, "findings.json")
    if not os.path.exists(fpath):
        return issues
    try:
        with open(fpath, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        return [f"[FP] findings.json 解析失败: {e}"]
    findings = data if isinstance(data, list) else data.get("findings", [])
    for f in findings:
        if not isinstance(f, dict):
            continue
        if (f.get("confidence") or "") != "确证":
            continue
        fid = f.get("id", "?")
        title = (f.get("title") or "")[:40]
        # ① 零结构确证：无任何结构化证据形态（工具告警直接确证形态）
        if not _has_structured_evidence(f):
            issues.append(f"[FP] 确证 {fid}「{title}」零结构化证据（claims/poc/refutations/preconditions/evidence 引用全缺）——工具告警或异常输出不得直接确证，先实测复现并补 refutations（方案 §1.2）")
            continue
        # ② 告警词确证且无反证
        corpus = f"{f.get('title', '')}\n{f.get('detail', '')}"
        if TOOL_ALERT_RE.search(corpus) and not f.get("refutations"):
            issues.append(f"[FP] 确证 {fid}「{title}」命中扫描器告警/版本命中特征且无 refutations——替代解释未排除（版本指纹误报/签名误报），补反证或降疑似（方案 §1.2）")
        # ③ 非实测来源确证（存量数据复检；引擎登记时应已降级）
        if (f.get("source") or "manual_test") != "manual_test":
            issues.append(f"[FP] 确证 {fid}「{title}」source={f.get('source')} 非实测来源——按 §1.2 应为疑似（引擎降级后回写确证须附实测与反证）")
    return issues


if __name__ == "__main__":
    for iss in run(sys.argv[1]):
        print(iss)
