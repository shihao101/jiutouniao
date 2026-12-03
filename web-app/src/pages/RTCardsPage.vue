<template>
  <div class="page">
    <div class="pagehead"><h2>红队任务卡</h2><span class="sub">RT-* 精确授权投影——多卡类别/目标/最大影响/时间窗/配额指挥室可见</span>
      <span class="flex1"></span>
      <button class="small" @click="load" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div v-if="err" style="color:var(--gold);font-size:12.5px;margin-bottom:8px">{{ err }}</div>
        <table v-if="rows.length" class="grid">
          <thead>
            <tr><th>类别</th><th>目标</th><th>状态</th><th>最大影响</th><th>允许动作</th><th>配额</th><th>时间窗</th><th>证据要求</th><th>停止条件</th><th>创建</th><th>到期</th></tr>
          </thead>
          <tbody>
            <tr v-for="t in rows" :key="t.id">
              <td><b>{{ t.category }}</b></td>
              <td style="font-family:monospace;font-size:11.5px">{{ t.target }}</td>
              <td><span class="badge" :style="{color: statusColor(t.status)}">{{ statusCN(t.status) }}</span></td>
              <td :style="{color: impactColor(t.max_impact_level || t.max_impact)}">{{ t.max_impact || '—' }}<div style="font-size:10.5px;color:var(--muted)" v-if="t.max_impact_level">{{ t.max_impact_level }}</div></td>
              <td style="font-size:11px">{{ (t.allowed_actions || []).join('、') || '不限' }}</td>
              <td :style="{color: quotaColor(t)}">{{ t.consumed_count }}/{{ Math.max(t.max_execution_count || 0, 1) }}</td>
              <td style="font-size:11.5px">{{ t.time_window || '—' }}<div style="font-size:10.5px;color:var(--muted)" v-if="t.not_before">起 {{ t.not_before }}</div></td>
              <td style="font-size:11.5px">{{ t.evidence_req || '—' }}</td>
              <td style="font-size:11.5px">{{ t.stop_condition || '—' }}</td>
              <td style="font-size:11.5px;color:var(--text2)">{{ t.created_at }}</td>
              <td style="font-size:11.5px" :style="{color: t.expires_at ? 'var(--gold)' : 'var(--muted)'}">{{ t.expires_at || '—' }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无红队任务卡——项目以红队模式启动并经人工授权后在此可见；无卡=无红队动作权限（RT_* 拒绝）。</p>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 UI-07）：红队任务卡页——只读直连 /api/projects/{id}/rt-cards，
// 精确授权字段（白名单/影响级别/配额消费/时间窗起点）投影展示；30s 节流轮询。
import { ref, onMounted, watch } from 'vue'
import { rtCardAPI } from '../api/client.js'
import { usePolling } from '../composables/usePolling.js'
import { projects } from '../stores/projects.js'

const rows = ref([]), loading = ref(false), err = ref('')

function statusColor(s) {
  return { active: 'var(--green)', pending_approval: 'var(--gold)', consumed: 'var(--muted)', expired: 'var(--red)', revoked: 'var(--red)' }[s] || 'var(--text2)'
}
function statusCN(s) {
  return { active: '生效中', pending_approval: '待批准', consumed: '已消耗', expired: '已过期', revoked: '已吊销' }[s] || s
}
function impactColor(v) {
  if (/exec|写|破坏|destruct/i.test(v || '')) return 'var(--red)'
  if (/probe|探测|写/.test(v || '')) return 'var(--gold)'
  return 'var(--green)'
}
function quotaColor(t) {
  const max = Math.max(t.max_execution_count || 0, 1)
  return t.consumed_count >= max ? 'var(--red)' : 'var(--green)'
}

async function load() {
  if (!projects.currentId) return
  loading.value = true; err.value = ''
  try { rows.value = (await rtCardAPI.list(projects.currentId)) || [] }
  catch (e) { err.value = e.message || String(e); rows.value = [] }
  finally { loading.value = false }
}
watch(() => projects.currentId, load)
usePolling(load)
onMounted(load)
</script>

<style scoped>
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
</style>
