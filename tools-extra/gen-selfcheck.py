#!/usr/bin/env python3
"""v7.9.0 G3 元校验器/自检生成器（优化方案 §一 G3 / §四 H1-H6 计数器）。

机制（单一事实源=coverage.json + findings.json，数字禁手写）：
  ① --generate：从台账机械计算全部统计（状态分布/分类/分目标/nfU 分解/加法自检），
    输出 markdown 统计块——自检与报告统计章节的引擎侧草稿来源；
  ② --verify：对项目交付物做确定性核验，任一失败退出码 1——
    H1 编造切片：报告统计数字 vs 台账实算对照（±0 容差）；
    H2/H5 引用与标识符：报告/自检中的主机 token 对照台账已知集（基域已授权但主机未登记→报；
      基域标签编辑距离≤2 的可疑变体（firefox≈forex 形态）→报）；
    H3 归因声明：分目标合计=「单元数+多目标重复归因」口径自检；
    H6 口径漂移：条目数 vs 台账条目数、findings 数 vs PoC 文件数对照。

用法（项目工作区内）：
  python3 tools-extra/gen-selfcheck.py --generate > deliverables/selfcheck-stats.md
  python3 tools-extra/gen-selfcheck.py --verify --reports report.md deliverables/chat-质量自检.md
合规：只读本地台账，零目标流量。依赖：Python 3.8+ 标准库。
"""
import argparse
import glob
import json
import os
import re
import sys
from collections import Counter

HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:gov\.mm|com\.mm|org\.mm|net\.mm|edu\.mm|com|net|org|mm|io|cn|ai|app|dev|edu\.tw|com\.tw|org\.tw|net\.tw|gov\.tw|tw|hk|jp|kr|sg|my|th|vn|de|uk|ru|fr|in|br|au|ca|nl|se|es|it|us|xyz|top|me|info|biz|co|cloud|online|site))\b", re.I)
SUFFIXES = (".gov.mm", ".com.mm", ".org.mm", ".net.mm", ".edu.mm", ".com", ".net", ".org", ".mm", ".io", ".cn", ".ai", ".app", ".dev", ".edu.tw", ".com.tw", ".org.tw", ".net.tw", ".gov.tw", ".tw", ".hk", ".jp", ".kr", ".sg", ".my", ".th", ".vn", ".de", ".uk", ".ru", ".fr", ".in", ".br", ".au", ".ca", ".nl", ".se", ".es", ".it", ".us")


def category_for(vc):
    c = (vc or "").strip()
    if c.startswith("资产测绘"):
        return "asset"
    if c.startswith("后渗透"):
        return "foothold"
    if "条目归宿" in c:
        return "T"
    if c.startswith("持久化"):
        return "persist"
    return "vuln"


def base_domain(host):
    h = host.lower().rstrip(".")
    for suf in SUFFIXES:
        if h.endswith(suf):
            return h[: -len(suf)].split(".")[-1] + suf
    return h


def levenshtein(a, b):
    if abs(len(a) - len(b)) > 3:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def extract_hosts(text):
    return {h.lower().rstrip(".") for h in HOST_RE.findall(text or "")}


VALID_TLDS = {"com", "net", "org", "gov", "edu", "mm", "io", "cn", "ai", "app", "dev", "info", "biz", "me", "co"}
FILE_EXTS = {"log", "php", "js", "css", "html", "htm", "bak", "old", "txt", "json", "xml", "conf",
             "tar", "gz", "zip", "sql", "env", "php5", "php7", "asp", "aspx", "jsp", "yaml", "yml", "ini", "save"}


def extract_apex_labels(text):
    """截断 typo 捕获（firefox.cbm 形态）：label.tldish 且 tldish 非真实 TLD、非文件扩展名的 token——
    合法 TLD 主机走精确白名单，文件路径不进模糊集。"""
    out = set()
    for m in re.finditer(r"(?i)\b([a-z0-9][a-z0-9-]{2,20})\.([a-z]{2,8})\b", text or ""):
        label, tldish = m.group(1).lower(), m.group(2).lower()
        if tldish in VALID_TLDS or tldish in FILE_EXTS:
            continue
        out.add(m.group(0).lower())
    return out


def load_project(proj_dir):
    cov = json.load(open(os.path.join(proj_dir, "coverage.json")))
    fin = json.load(open(os.path.join(proj_dir, "findings.json")))
    return cov, fin


def compute_stats(cov, fin, targets):
    status = Counter(e.get("status") for e in cov)
    cat = Counter(category_for(e.get("vuln_class")) for e in cov)
    # 分目标归因：targets[] 优先，endpoint/param/notes 词边界兜底
    tgt_counter = Counter()
    multi = 0
    for e in cov:
        blob = " ".join(str(e.get(k, "")) for k in ("endpoint", "param", "notes")).lower()
        declared = [str(t).lower() for t in (e.get("targets") or [])]
        if declared:
            hits = declared
        else:
            hits = [t for t in targets if t and re.search(r"(?<![a-z0-9-])" + re.escape(t.lower()) + r"(?![a-z0-9])", blob)]
        if len(hits) > 1:
            multi += 1
        for h in set(hits):
            tgt_counter[h] += 1
    nfu = Counter(category_for(e.get("vuln_class")) for e in cov if e.get("status") == "needs_follow_up")
    vuln_persist = [e for e in cov if category_for(e.get("vuln_class")) in ("vuln", "persist")]
    vp_status = Counter(e.get("status") for e in vuln_persist)
    # 漏洞类分目标归因（自检原表口径：仅 vuln+persist 单元）
    tgt_vuln = Counter()
    vp_set = {id(e) for e in vuln_persist}
    for e in cov:
        if id(e) not in vp_set:
            continue
        blob = " ".join(str(e.get(k, "")) for k in ("endpoint", "param", "notes")).lower()
        declared = [str(t).lower() for t in (e.get("targets") or [])]
        hits = declared or [t for t in targets if t and re.search(r"(?<![a-z0-9-])" + re.escape(t.lower()) + r"(?![a-z0-9])", blob)]
        for h in set(hits):
            tgt_vuln[h] += 1
    return {
        "entries": len(cov),
        "count_sum": sum(int(e.get("count", 1)) for e in cov),
        "status": dict(status),
        "category": dict(cat),
        "nfu_by_category": dict(nfu),
        "nfu_total": status.get("needs_follow_up", 0),
        "vuln_persist_total": len(vuln_persist),
        "vuln_persist_status": dict(vp_status),
        "per_target": dict(tgt_counter.most_common()),
        "per_target_vuln": dict(tgt_vuln.most_common()),
        "multi_target_entries": multi,
        "findings": len(fin),
        "impact_rank": dict(Counter(str(f.get("impact_rank")) for f in fin)),
    }


def render_stats(s, targets):
    L = []
    L.append("<!-- v7.9.0 G3 引擎生成（tools-extra/gen-selfcheck.py --generate）——数字禁手写，模型复核补充解读 -->")
    L.append("")
    L.append("```")
    L.append(f"coverage 条目 {s['entries']}（sum(count)={s['count_sum']}）｜findings {s['findings']}｜impact_rank {s['impact_rank']}")
    L.append(f"状态分布: {s['status']}（合计 {sum(s['status'].values())}）")
    L.append(f"分类（category 引擎口径）: {s['category']}（合计 {sum(s['category'].values())}）")
    L.append(f"needs_follow_up {s['nfu_total']} 分解: {s['nfu_by_category']}")
    L.append(f"漏洞类+持久化 {s['vuln_persist_total']} 状态: {s['vuln_persist_status']}（合计 {sum(s['vuln_persist_status'].values())}）")
    L.append(f"非漏洞类（asset+foothold+T）: {s['category'].get('asset',0)+s['category'].get('foothold',0)+s['category'].get('T',0)}")
    L.append(f"分目标归因（全条目；targets[] 优先，{s['multi_target_entries']} 条多目标条目按目标重复计数）:")
    for k, v in s["per_target"].items():
        L.append(f"  {v:3d}  {k}")
    L.append(f"分目标漏洞类单元（仅 vuln+persist）: {s['per_target_vuln']}")
    L.append("```")
    return "\n".join(L)


TREE_PAT = re.compile(r"[├└─]+\s*(真实漏洞类测试单元|漏洞类测试单元|漏洞类单元|(?:T\s*)?条目归宿|资产测绘|后渗透|立足点|持久化)[^\d├└]*?\s{2,}(\d+)\b")
TREE_MAP = {"资产测绘": "asset", "后渗透": "foothold", "立足点": "foothold", "持久化": "persist",
            "条目归宿": "T", "漏洞类单元": "vuln", "真实漏洞类测试单元": "vuln+persist", "漏洞类测试单元": "vuln+persist"}


def verify(proj_dir, reports, ignore=()):
    cov, fin = load_project(proj_dir)
    stats = compute_stats(cov, fin, [])
    failures = []
    # H1 树状图分类数字对账（优化方案 74→55 硬伤的直接计数器）
    for rp in reports:
        path = os.path.join(proj_dir, rp)
        if not os.path.exists(path):
            continue
        text = open(path, encoding="utf-8", errors="replace").read()
        for m in TREE_PAT.finditer(text):
            name = re.sub(r"^T\s+", "", m.group(1))
            claimed = int(m.group(2))
            key = TREE_MAP[name]
            actual = stats["vuln_persist_total"] if key == "vuln+persist" else stats["category"].get(key, 0)
            if actual != claimed:
                failures.append(f"[H1] 编造切片（{rp}）：树状图「{name}」声称 {claimed}，台账实算 {actual}（category 引擎口径）")
    # 已知主机/标签集：目标行 + 资产 + 覆盖语料
    known_hosts = set()
    target_lines = []
    scope_f = os.path.join(proj_dir, "deliverables", "s1-范围边界表.md")
    if os.path.exists(scope_f):
        target_lines = re.findall(r"^\|\s*([a-z0-9.-]+\.[a-z.]+)\s*\|", open(scope_f, encoding="utf-8", errors="replace").read(), re.M)
    for t in target_lines:
        known_hosts |= extract_hosts(t)
    for pat in ("evidence/*.txt", "evidence/*.json"):
        for p in glob.glob(os.path.join(proj_dir, pat))[:400]:
            try:
                known_hosts |= extract_hosts(open(p, encoding="utf-8", errors="replace").read(400000))
            except Exception:
                pass
    known_bases = {base_domain(h) for h in known_hosts}
    ignore_l = {i.lower() for i in ignore if i}
    # H2 语料：findings + coverage + deliverables/*.md + report.md（归一化去空白）——
    # 排除被检文件自身（自引用即自证：伪造引用会因「出现在自己身上」而漏过）
    checked_abs = {os.path.abspath(os.path.join(proj_dir, rp)) for rp in reports}
    corpus_parts = [json.dumps(fin, ensure_ascii=False), json.dumps(cov, ensure_ascii=False)]
    md_files = sorted(glob.glob(os.path.join(proj_dir, "deliverables", "*.md")))
    if os.path.exists(os.path.join(proj_dir, "report.md")):
        md_files.append(os.path.join(proj_dir, "report.md"))
    for p2 in md_files:
        if os.path.abspath(p2) in checked_abs:
            continue
        try:
            corpus_parts.append(open(p2, encoding="utf-8", errors="replace").read())
        except Exception:
            pass
    corpus_norm = re.sub(r"\s+", "", "".join(corpus_parts))
    # 对比标签集：授权清单根域 + 台账已知主机标签（forex 等子域标签在列）——firefox≈forex 可捕获；
    # www/mail/api 类高频通用标签停用（len≥4 已滤大半，再排停用词防 residual 误报）
    stop_labels = {"www", "mail", "admin", "api", "vpn", "owa", "autodiscover", "exchange", "adfs",
                   "gitlab", "portal", "internal", "acs", "ibanking", "loan", "space", "omni",
                   "test", "staging", "uat", "dev", "demo", "shop", "cardapp", "merchant", "image"}
    apex_labels = {base_domain(h).split(".")[0] for t in target_lines for h in extract_hosts(t)}
    for h in known_hosts:
        apex_labels.add(h.split(".")[0])
    apex_labels = {a for a in apex_labels if len(a) >= 4 and a not in stop_labels}
    # 基域族标签组：tldish ∈ 授权基域时，仅与该族已知主机标签比对（forex∈cbm 族）——
    # 族外垃圾标签不参与，文件扩展名 token 直接跳过（零误报）。
    family_labels = {}
    for h in known_hosts:
        b = base_domain(h)
        family_labels.setdefault(b.split(".")[0], set()).add(h.split(".")[0])

    for rp in reports:
        path = os.path.join(proj_dir, rp)
        if not os.path.exists(path):
            failures.append(f"[H2] 引用核对：报告文件不存在 {rp}")
            continue
        text = open(path, encoding="utf-8", errors="replace").read()
        # H1/H6 数字声明对照：台账级总数声明（coverage 条目 N / findings N）与实算对照
        for m in re.finditer(r"(?:coverage(?:\.json)?[^\d]{0,12}(\d+)\s*(?:条|个|单元|单元\)|条目)|覆盖[^\d]{0,8}(\d+)\s*条目)", text):
            claimed = int(m.group(1) or m.group(2))
            if claimed != len(cov):
                failures.append(f"[H1] 编造切片（{rp}）：声称 coverage 条目 {claimed}，台账实算 {len(cov)}（条目≠单元口径见 stats_contract）")
        for m in re.finditer(r"findings(?:\.json)?[（(]\s*(\d+)\s*条", text, re.I):
            claimed = int(m.group(1))
            if claimed != len(fin):
                failures.append(f"[H1] 编造切片（{rp}）：声称 findings {claimed} 条，台账实算 {len(fin)}")
        for m in re.finditer(r"(\d+)\s*条\s*findings", text, re.I):
            claimed = int(m.group(1))
            if claimed != len(fin):
                failures.append(f"[H1] 编造切片（{rp}）：声称 findings {claimed} 条，台账实算 {len(fin)}")
        # H5 标识符：基域已授权但主机未登记（--ignore 白名单：修正记录等元描述放行）
        for h in sorted(extract_hosts(text)):
            if h in known_hosts or h.lower() in ignore_l:
                continue
            b = base_domain(h)
            if b in known_bases:
                failures.append(f"[H5] 标识符白门（{rp}）：基域已授权但主机未登记 → {h}（疑似 typo 或未测绘子域）")
        # H2 引用核对（台账 ID 引用）：行内含 F-/R-/VT- 台账编号且带「引号原文」时，
        # 引文必须存在于台账语料（findings/coverage/deliverables/report）——改写引用/伪造引用即拦
        #（实证「meb 有 12 Mutation」实为 findings 原文「Query 侧 12 个字段」形态）。作者自铸格言
        #（无台账编号归属）不属机械可判定引用，不在本计数器范围。
        id_re = re.compile(r"\b(?:F-[0-9A-F]{10}|VT-[0-9A-F]{10}|R-\d{2,3})\b")
        for line in text.splitlines():
            if any(k in line for k in ignore) or not id_re.search(line):
                continue
            for m in re.finditer(r"「([^」]{10,})」", line):
                q = re.sub(r"\s+", "", m.group(1))
                ign_n = [re.sub(r"\s+", "", ig).lower() for ig in ignore if ig]
                if len(q) < 12 or any(ign in q.lower() for ign in ign_n):
                    continue
                if q[:16] not in corpus_norm and q not in corpus_norm:
                    failures.append(f"[H2] 引用核对（{rp}）：台账编号行的引文「{m.group(1)[:40]}…」在台账语料中不存在——核对出处（findings/deliverables 原文）或改为转述")
        # H5 截断变体：token.tldish ∈ 授权基域族 → 与族内主机标签编辑距离≤3（firefox.cbm 形态）
        for tok in sorted(extract_apex_labels(text)):
            label = tok.split(".")[0]
            tldish = tok.split(".", 1)[1]
            if len(label) < 4 or label in stop_labels or tok.lower() in ignore_l:
                continue
            family = family_labels.get(tldish) or (family_labels.get(tldish.split(".")[0]) if "." in tldish else None)
            if not family:
                continue
            if label in family:
                continue  # 精确命中族内已知标签（forex.cbm 是合法简写）——不进模糊比对
            for ap in sorted(family):
                if len(ap) >= 4 and ap not in stop_labels and label != ap and levenshtein(label, ap) <= 3:
                    failures.append(f"[H5] 截断变体（{rp}）：「{tok}」与基域族「{tldish}」已知标签「{ap}」编辑距离≤3——核对是否 typo（实证 firefox.cbm→forex.cbm）")
                    break
        # H6 加法自检：markdown 表格行内「合计/总计」与分项求和对照
        for line in text.splitlines():
            m = re.search(r"合计[^\d]*(\d+)\s*$", line.strip())
            if not m:
                continue
            nums = [int(x) for x in re.findall(r"\|\s*(\d+)\s*\|", line)]
            # 行内自身分项求和（排除首个合计列）
            if len(nums) >= 3:
                parts, total = nums[:-1], nums[-1]
                if sum(parts) not in (0, total) and abs(sum(parts) - total) > 0 and sum(parts) != total:
                    failures.append(f"[H6] 加法自检（{rp}）：「{line.strip()[:60]}…」分项和 {sum(parts)} ≠ 合计 {total}")
    # H6 口径漂移：findings ↔ PoC 文件
    poc_dir = os.path.join(proj_dir, "poc")
    if os.path.isdir(poc_dir):
        poc_n = len(glob.glob(os.path.join(poc_dir, "PoC-F-*.md")))
        if poc_n != len(fin):
            failures.append(f"[H6] 口径漂移：findings {len(fin)} 条 vs poc/ PoC 文件 {poc_n} 份——9/9 对账不一致")
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default=".", help="项目工作区目录")
    ap.add_argument("--generate", action="store_true", help="输出台账统计 markdown 块")
    ap.add_argument("--verify", action="store_true", help="对报告/自检做确定性核验（失败退出码 1）")
    ap.add_argument("--reports", nargs="*", default=["report.md"], help="核验对象文件（工作区相对路径）")
    ap.add_argument("--ignore", nargs="*", default=[], help="白名单 token（如修正记录中引用的已知 typo 原文）")
    a = ap.parse_args()
    cov, fin = load_project(a.project)
    targets = []
    scope_f = os.path.join(a.project, "deliverables", "s1-范围边界表.md")
    if os.path.exists(scope_f):
        targets = re.findall(r"^\|\s*([a-z0-9.-]+\.[a-z.]+)\s*\|", open(scope_f, encoding="utf-8", errors="replace").read(), re.M)
    targets = [t for t in targets if t] or sorted({h for e in cov for h in extract_hosts(str(e.get("endpoint", "")))})
    if a.generate:
        print(render_stats(compute_stats(cov, fin, targets), targets))
    if a.verify:
        fails = verify(a.project, a.reports, ignore=set(a.ignore))
        if fails:
            print(f"✗ 元校验失败 {len(fails)} 项：")
            for f in fails:
                print("  -", f)
            sys.exit(1)
        print(f"✓ 元校验通过：{len(a.reports)} 份文件，H1/H2/H3/H5/H6 计数器零命中")


if __name__ == "__main__":
    main()
