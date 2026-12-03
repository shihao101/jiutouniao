#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v8.7.0 B1 提示词版本标注 lint：prompts/ 与 heads/ 中的开发期溯源版本标注应趋零。

允许残留：frontmatter、代码标识符（如 v860_* 测试名不在扫描域）、无。
规则：每个文件超过 3 处版本标注即失败（防后续迭代再把版本号写回提示词）。
用法：python3 scripts/lint_prompt_version_tags.py   # 退出码 0=通过
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ["prompts", "heads"]
PAT = re.compile(r"v\d+\.\d+(?:\.\d+)?")
ALLOW_HEADING = ("## 流程语义（v6.6.0 SP-⑩）",)  # 测试断言锚点，豁免
ALLOW = 3  # 每文件容忍上限（正文引用引擎门名等合法场景）


def main() -> int:
    bad = []
    for d in SCAN_DIRS:
        for f in sorted((ROOT / d).glob("*.md")):
            text = f.read_text(encoding="utf-8")
            for h in ALLOW_HEADING:
                text = text.replace(h, "")
            n = len(PAT.findall(text))
            if n > ALLOW:
                bad.append((str(f.relative_to(ROOT)), n))
    if bad:
        for path, n in bad:
            print(f"FAIL {path}: {n} 处版本标注（上限 {ALLOW}）——溯源信息归 CHANGELOG，不进提示词")
        return 1
    print(f"lint 通过：{', '.join(SCAN_DIRS)} 版本标注均在容忍线内")
    return 0


if __name__ == "__main__":
    sys.exit(main())
