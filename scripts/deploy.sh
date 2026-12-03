#!/usr/bin/env bash
# 九头鸟部署守卫（v3.7.7）：部署前检查有无运行中项目，避免重建容器打断正在执行的渗透任务。
# 用法: bash scripts/deploy.sh [--force]   （--force 跳过守卫，风险自担）
set -e
R="$(cd "$(dirname "$0")/.." && pwd)"
cd "$R"
FORCE="${1:-}"

TOKEN=$(python3 -c "import json;print(json.load(open('config.json')).get('auth_token',''))" 2>/dev/null || echo "")
if [ -z "$TOKEN" ]; then
  # v9.6.6（v9.5.2 部署实报修复）：无 auth_token 时运行检查被静默跳过——部署悄悄打断
  # 运行中任务（JT-XXXXXXXX 实报）。防呆：醒目警告 + 5 秒反悔窗口（Ctrl-C 中止），
  # 确认无运行任务或接受打断风险后自动继续。
  echo "⚠ config.json 无 auth_token——无法自动检查运行中项目，部署将打断正在执行的渗透任务！"
  echo "  （运行任务可从引擎日志或 projects/ 目录确认；确无任务或接受打断请等待继续）"
  for i in 5 4 3 2 1; do echo "  ${i}s 后继续（Ctrl-C 中止）…"; sleep 1; done
else
  RUNNING=$(curl -s -m 5 -H "Authorization: Bearer $TOKEN" http://localhost:8787/api/projects | \
    python3 -c "import json,sys;ps=json.load(sys.stdin);print(','.join(p['id']+' '+p['name'] for p in ps if p['status']=='running'))" 2>/dev/null || true)
  if [ -n "$RUNNING" ] && [ "$FORCE" != "--force" ]; then
    echo "❌ 有项目正在运行，部署会将其打断并置为 paused："
    echo "$RUNNING" | sed 's/^/    /'
    echo "   等任务完成后再部署，或确认无碍后用 --force 强制部署（项目会自动进入断点续跑）。"
    exit 1
  fi
  [ -n "$RUNNING" ] && echo "⚠ --force：有运行中项目将被打断（断点续跑兜底）"
fi

# v9.6.0（方案 V1.0 §6.2 非 root 运行）：宿主数据卷预处理为 uid 1000 属主
#（容器内运行用户 uid=1000；projects/logs 必须可写，config/heads/skills/prompts 只读挂载不受影响）
for d in projects logs; do
  [ -d "$R/$d" ] || mkdir -p "$R/$d"
  chown -R 1000:1000 "$R/$d" 2>/dev/null || echo "⚠ $d 属主调整失败（继续，容器内可能写受限）"
done

echo "① 构建镜像…"; docker compose build jiutouniao
echo "② 替换容器…"; docker compose up -d jiutouniao
sleep 6
# v5.1.2：就绪检查重试 6 次（防 Kali 大镜像冷启动 >6s 误报失败且无回滚）
echo "③ 就绪检查…"
INFO=""
for i in 1 2 3 4 5 6; do
  INFO=$(curl -s -m 5 http://localhost:8787/api/public/info) && [ -n "$INFO" ] && break
  [ "$i" = "6" ] && { echo "❌ 就绪检查失败（排查：docker logs jiutouniao | tail -20）"; exit 1; }
  echo "   第 $i 次未就绪，5s 后重试…"; sleep 5
done
echo "$INFO"
echo; echo "✅ 部署完成"
