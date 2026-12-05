#!/usr/bin/env bash
# v5.1.4 收包方轻量验收（不依赖 go/容器/config.json）：包完整性 + 关键路径 + 敏感排除
# 用法: bash scripts/verify_package.sh dist/jiutouniao_v<版本>_部署包.zip
set -u
Z="${1:-}"
[ -f "$Z" ] || { echo "❌ 包不存在: $Z"; exit 1; }
unzip -tqq "$Z" >/dev/null || { echo "❌ ZIP 结构损坏"; exit 1; }
FAIL=0
need() { unzip -l "$Z" | grep -q "jiutouniao/$1" && echo "  ✓ $1" || { echo "  ✗ 缺失 $1"; FAIL=1; }; }
ban()  { unzip -l "$Z" | grep -qE "jiutouniao/$1" && { echo "  ✗ 禁入项泄漏: $1"; FAIL=1; } || echo "  ✓ 已排除 $1"; }
echo "== 部署包验收: $(basename "$Z") =="
need "server/go.mod"
W=$(unzip -l "$Z" | grep -c "jiutouniao/server/internal/web/.*\.go"); [ "$W" -ge 3 ] && echo "  ✓ server/internal/web 源码 ($W 文件)" || { echo "  ✗ web 源码缺失 ($W)"; FAIL=1; }
E=$(unzip -l "$Z" | grep -c "jiutouniao/server/internal/engine/.*\.go"); [ "$E" -ge 10 ] && echo "  ✓ engine 源码 ($E 文件)" || { echo "  ✗ engine 源码不足 ($E)"; FAIL=1; }
S=$(unzip -l "$Z" | grep -c "jiutouniao/skills/.*\.md"); [ "$S" -ge 100 ] && echo "  ✓ 技能库 ($S)" || { echo "  ✗ 技能不足 ($S)"; FAIL=1; }
need "eval/gates/coverage_gate.py"; need "web-app/package-lock.json"
# v10.0.2（瘦身）：node_modules 不入包——febuilder 以 npm ci 联网回退构建（Makefile pack: web）；
# 包内改验 npm ci 前提（package-lock）与 febuilder 回退逻辑存在
N=$(unzip -l "$Z" | grep -c "jiutouniao/web-app/node_modules/"); [ "$N" -eq 0 ] && echo "  ✓ node_modules 已出包" || { echo "  ✗ node_modules 残留 $N 项"; FAIL=1; }
T=$(unzip -l "$Z" | grep -c "jiutouniao/.*_test\.go"); [ "$T" -eq 0 ] && echo "  ✓ 测试文件已出包（随仓库交付）" || { echo "  ✗ 测试文件残留 $T 项"; FAIL=1; }
need "config.example.json"; need "docker-compose.yml"; need "Dockerfile"; need "scripts/deploy.sh"
# v10.0.2 复验：构建上下文完备性——Dockerfile 全部 COPY 源必须存在于包内（实测曾漏
# nuclei-templates tar.gz，包内 docker build 必失败）
rm -rf /tmp/pkgctx-verify && mkdir -p /tmp/pkgctx-verify && unzip -qq "$Z" -d /tmp/pkgctx-verify
MISS=0
while read -r src; do
  case "$src" in --from=*) continue ;; esac
  if [ ! -e "/tmp/pkgctx-verify/jiutouniao/$src" ]; then echo "  ✗ 构建上下文缺失: $src"; MISS=1; fi
done < <(unzip -p "$Z" "jiutouniao/Dockerfile" | grep -E "^COPY " | awk '{print $2}' | sort -u)
[ "$MISS" -eq 0 ] && echo "  ✓ Dockerfile COPY 源完备" || FAIL=1
rm -rf /tmp/pkgctx-verify
ban "config.json"; ban "projects/"; ban ".env"; ban "jiutouniao.db"
[ "$FAIL" -eq 0 ] && echo "✅ 包验收通过" || { echo "❌ 包验收失败"; exit 1; }
