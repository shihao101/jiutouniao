<template>
  <div class="page">
    <div class="pagehead"><h2>沙箱中心</h2><span class="sub">SBX-01..07 隔离执行投影（Docker 容器级 / Local 进程级，fail-closed）</span></div>
    <div class="card">
      <div class="sec-title">沙箱隔离控制矩阵（已投产配置）</div>
      <table class="grid">
        <thead><tr><th>编号</th><th>控制项</th><th>当前策略</th></tr></thead>
        <tbody>
          <tr v-for="c in controls" :key="c.id">
            <td><b>{{ c.id }}</b></td>
            <td>{{ c.name }}</td>
            <td style="color:var(--text2)">{{ c.policy }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <div class="sec-title">执行通道状态与异步沙箱实例（真实投影）</div>
      <p style="font-size:12px;margin:4px 0;color:var(--text2)">
        <span class="chip" :style="{color: cfg.required ? 'var(--gold)' : 'var(--muted)'}">sandbox_required={{ cfg.required ? 'true（生产隔离强制）' : 'false（开发模式）' }}</span>
        <span class="chip" :style="{color: cfg.assembled ? 'var(--green)' : 'var(--muted)'}">执行器 {{ cfg.assembled ? '已装配' : '未装配' }}</span>
        <span class="chip" :style="{color: cfg.docker_available ? 'var(--green)' : 'var(--red)'}">Docker Daemon {{ cfg.docker_available ? '可用' : '不可用' }}</span>
      </p>
      <table v-if="jobs.length" class="grid">
        <thead><tr><th>JobID</th><th>状态</th><th>退出码</th><th>命令</th><th>清理</th></tr></thead>
        <tbody>
          <tr v-for="j in jobs" :key="j.id">
            <td style="font-family:monospace;font-size:11.5px">{{ j.id }}</td>
            <td><span class="badge" :style="{color: jobColor(j.state)}">{{ j.state }}</span></td>
            <td>{{ j.exit_code }}</td>
            <td style="font-family:monospace;font-size:11px;max-width:280px;overflow-wrap:anywhere">{{ j.command }}</td>
            <td style="font-size:11px" :style="{color: j.cleanup_error ? 'var(--red)' : 'var(--muted)'}">{{ j.cleanup_error || 'ok' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无沙箱异步任务实例——run_async 于沙箱装配时生成（状态 running→finished/failed/cancelled 真实生命周期）。</p>
    </div>
  </div>
</template>
<script setup>
// v10.0.1（P1-05）：沙箱中心——控制矩阵 + 真实实例投影（GET /sandboxes：
// 配置/装配/守护可用性三层如实区分 + .async job 真实生命周期）。
import { ref, onMounted } from 'vue'
import { sandboxAPI } from '../api/client.js'
import { projects } from '../stores/projects.js'
const cfg = ref({ required: false, assembled: false, docker_available: false })
const jobs = ref([])
async function load() {
  if (!projects.currentId) return
  try {
    const d = await sandboxAPI.list(projects.currentId)
    cfg.value = d?.config || cfg.value
    jobs.value = d?.jobs || []
  } catch { /* 真实失败如实展示空态 */ }
}
onMounted(load)
function jobColor(s) {
  return { finished: 'var(--green)', running: 'var(--accent2)', failed: 'var(--red)', cancelled: 'var(--muted)' }[s] || 'var(--text2)'
}
const controls = [
  { id: 'SBX-01', name: '文件系统隔离', policy: '仅挂载任务工作目录 /work；宿主敏感路径不可见' },
  { id: 'SBX-02', name: '数据隔离', policy: '跨项目数据不可见；根文件系统只读 + /tmp 独立 tmpfs' },
  { id: 'SBX-03', name: '权限裁剪', policy: 'cap-drop ALL + no-new-privileges + 非 root（uid 1000）' },
  { id: 'SBX-04', name: '执行时限', policy: '120s 硬上限，超时强制销毁容器' },
  { id: 'SBX-05', name: '资源上限', policy: 'pids-limit 128 / memory 256m' },
  { id: 'SBX-06', name: '网络隔离', policy: '默认 network=none（fail-closed）；受控放通需显式配置' },
  { id: 'SBX-07', name: '自检', policy: 'docker 不可用时 fail-closed 拒绝创建任务环境' },
]
</script>

<style scoped>
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.sec-title{font-weight:600;font-size:13px;margin-bottom:10px}
.card{margin-bottom:12px}
.card.pending{border-style:dashed}
</style>
