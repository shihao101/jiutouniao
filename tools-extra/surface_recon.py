#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v8.5.0 G3（P2-9）surface 五维方法账解析器。

docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md §一 G3：
分母必须是机器产物——从 evidence/ 目录文件名与工具回执解析出五维攻击面
（DNS 与子域 / 端口 / 路径与目录 / 参数 / JS 与接口）的枚举方法账，输出 surface.json。
核心语义：没有方法不等于没有东西——未枚举的维度记 unknown 格，直接进缺口矩阵。

用法：
    python3 surface_recon.py --evidence-dir <项目>/evidence [--out surface.json] [--selftest]

输出契约（引擎 P2-10 收口门消费）：
    {"version":"1.0.0","dimensions":{"dns":{"method":"...","unknown":bool,...},...}}
"""
import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

# 五维 → 证据文件名工具模式（只认文件名前缀，不读内容，确定性解析）
DIMENSIONS = {
    "dns": ["subfinder", "amass", "ctlog", "ct-", "certspotter", "dig", "whois", "dnsrecon", "被动测绘", "子域"],
    "ports": ["nmap", "masscan", "rustscan", "端口扫描"],
    "paths": ["ffuf", "gobuster", "dirsearch", "dirb", "wfuzz", "content-discovery", "目录"],
    "params": ["arjun", "param-", "parammine", "参数挖掘", "隐藏参数"],
    "js_api": ["js-", "-js", "linkfinder", "api-", "-api", "javascript", "接口清单"],
}


def parse_evidence_dir(evidence_dir):
    """扫描 evidence 目录，产出五维方法账。缺证据的维度记 unknown。"""
    dims = {}
    try:
        names = sorted(os.listdir(evidence_dir))
    except OSError:
        names = []
    lowered = [n.lower() for n in names]
    for dim, patterns in DIMENSIONS.items():
        hits = [names[i] for i, n in enumerate(lowered)
                if any(p in n for p in patterns)]
        if hits:
            dims[dim] = {
                "method": "evidence:" + hits[0],
                "source_files": hits[:10],
                "unknown": False,
            }
        else:
            dims[dim] = {
                "method": "unknown",
                "source_files": [],
                "unknown": True,
            }
    return {
        "version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dimensions": dims,
    }


def selftest():
    """自测：构造假 evidence 目录 → 断言五维解析与 unknown 语义。"""
    with tempfile.TemporaryDirectory() as td:
        ev = os.path.join(td, "evidence")
        os.makedirs(ev)
        for fn in ["s2-subfinder-ct.txt", "s2-nmap-t1.txt", "s4-ffuf-backup.json",
                   "s4-arjun-hidden-params.txt", "s2-js-endpoints.txt"]:
            with open(os.path.join(ev, fn), "w", encoding="utf-8") as f:
                f.write("fixture\n")
        out = parse_evidence_dir(ev)
        dims = out["dimensions"]
        assert set(dims) == {"dns", "ports", "paths", "params", "js_api"}, dims
        for dim in ("dns", "ports", "paths", "params", "js_api"):
            assert not dims[dim]["unknown"], f"{dim} 有证据文件不应 unknown"
            assert dims[dim]["source_files"], dim
        # 空目录：全 unknown
        with tempfile.TemporaryDirectory() as td2:
            out2 = parse_evidence_dir(os.path.join(td2, "evidence"))
            assert all(v["unknown"] for v in out2["dimensions"].values())
            assert all(v["method"] == "unknown" for v in out2["dimensions"].values())
        # JSON 可序列化
        json.dumps(out, ensure_ascii=False)
    print("PASS surface_recon selftest: 五维解析 + unknown 语义 + 空目录全 unknown")


def main():
    ap = argparse.ArgumentParser(description="surface 五维方法账解析器 v8.5.0")
    ap.add_argument("--evidence-dir", required=False)
    ap.add_argument("--out", default="surface.json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return 0
    if not args.evidence_dir:
        ap.error("--evidence-dir 必填（或 --selftest）")
    result = parse_evidence_dir(args.evidence_dir)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    unknown = [k for k, v in result["dimensions"].items() if v["unknown"]]
    print(f"surface 方法账已写入 {args.out}（unknown 维度：{', '.join(unknown) if unknown else '无'}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
