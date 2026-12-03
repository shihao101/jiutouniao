#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v8.5.0 §七：版本四处一致性校验——docs/优化方案_无凭证广度深度保障总案_v8.5.0_20261202.md。

版本漏更已发生两次（v6.1.0 实证 v6.0.1 陈旧展示、v8.5.0 前 README 停在 v8.4.3）。
本脚本在 make pack 前置校验四处一致：
  1. server/internal/version/version.go   App 常量（单一事实源）
  2. README.md 头部版本行
  3. CHANGELOG.md 顶部节
  4. web-app/src/data/changelog.js 数组头部条目

用法：python3 scripts/verify_version_consistency.py [--expect 8.5.0]
任一处不一致退出码 1（CI / make pack 拦截发版）。
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def main():
    expect = None
    if "--expect" in sys.argv:
        idx = sys.argv.index("--expect")
        if idx + 1 >= len(sys.argv):
            print("FAIL --expect 缺参数值（用法 --expect 8.5.0）")
            return 1
        expect = sys.argv[idx + 1]

    # ① 单一事实源
    m = re.search(r'const App = "(\d+\.\d+\.\d+)"', read("server/internal/version/version.go"))
    if not m:
        print("FAIL version.go 未找到 App 常量")
        return 1
    ver = m.group(1)

    if expect and ver != expect:
        print(f"FAIL version.go App={ver} 期望 {expect}")
        return 1

    errs = []

    # ② README 头部版本行
    rm = re.search(r"当前版本 \*\*v([\d.]+)\*\*", read("README.md"))
    if not rm or rm.group(1) != ver:
        errs.append(f"README.md 头部版本行={rm.group(1) if rm else '缺失'} ≠ {ver}")

    # ③ CHANGELOG.md 顶部节
    cm = re.search(r"## v([\d.]+) · ", read("CHANGELOG.md"))
    if not cm or cm.group(1) != ver:
        errs.append(f"CHANGELOG.md 顶部节={cm.group(1) if cm else '缺失'} ≠ {ver}")

    # ④ changelog.js 数组头部条目
    js = read("web-app/src/data/changelog.js")
    jm = re.search(r"v:\s*'v([\d.]+)'", js)
    if not jm or jm.group(1) != ver:
        errs.append(f"changelog.js 头部条目={jm.group(1) if jm else '缺失'} ≠ {ver}")

    if errs:
        for e in errs:
            print("FAIL", e)
        print(f"版本一致性校验失败：单一事实源 {ver}；请同步四处后重新打包")
        return 1
    print(f"PASS 版本四处一致：{ver}（version.go / README / CHANGELOG.md / changelog.js）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
