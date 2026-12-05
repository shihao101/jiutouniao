<template>
  <div class="page">
    <div class="pagehead"><h2>任务中心</h2><span class="sub">子任务台账 + 阶段任务图拓扑（真实 DAG 快照投影）</span>
      <span class="flex1"></span>
      <span class="chip" :style="{color: runningCount ? 'var(--green)' : 'var(--muted)'}">{{ runningCount ? `● ${runningCount} 个执行中` : '○ 无执行中任务' }}</span>
      <button class="small" @click="refresh" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div class="sec-title">阶段进度</div>
        <div class="stage-grid">
          <div v-for="[st, s] in projects.stageEntries" :key="st" class="stage-cell" :class="s.status">
            <div class="stage-name">{{ STAGE_NAMES[st] || st }}</div>
            <div class="stage-status">{{ stageCN(s.status) }}</div>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="sec-title">子任务清单（{{ filtered.length }}/{{ subtasks.length }}）</div>
        <div style="display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;align-items:center">
          <input v-model="q" placeholder="搜索标题/详情…" style="flex:1;min-width:160px;max-width:280px">
          <select v-model="stF" style="max-width:130px">
            <option value="">全部状态</option>
            <option v-for="s in states" :key="s" :value="s">{{ taskCN(s) }}</option>
          </select>
          <select v-model="stageF" style="max-width:110px">
            <option value="">全部阶段</option>
            <option v-for="[st] in projects.stageEntries" :key="st" :value="st">{{ st }}</option>
          </select>
        </div>
        <table v-if="filtered.length" class="grid">
          <thead><tr><th>阶段</th><th>标题</th><th>状态</th><th>更新</th></tr></thead>
          <tbody>
            <tr v-for="t in filtered" :key="t.id">
              <td class="chip">{{ t.stage }}</td>
              <td><b>{{ t.title }}</b><div style="color:var(--muted);font-size:11px" v-if="t.detail">{{ String(t.detail).slice(0, 90) }}</div></td>
              <td><span class="badge" :style="{color: taskColor(t.status)}">{{ taskCN(t.status) }}</span></td>
              <td style="font-size:11.5px;color:var(--text2)">{{ fmtDateTime(t.updated_at || t.created_at) }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else-if="subtasks.length" style="color:var(--muted);font-size:12.5px;margin:4px 0">无匹配子任务——调整筛选条件。</p>
        <p v-else style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无子任务——阶段运行时由调度器拆解生成。</p>
      </div>
      <div class="card">
        <div class="sec-title">阶段任务图拓扑（真实快照）</div>
        <div v-if="!graphNodes.length" style="color:var(--muted);font-size:12.5px">暂无任务图——阶段运行时由调度器生成并持久化。</div>
        <table v-else class="grid">
          <thead><tr><th>节点</th><th>状态</th><th>依赖</th><th>租约</th></tr></thead>
          <tbody>
            <tr v-for="n in graphNodes" :key="n.id">
              <td style="font-family:monospace;font-size:11.5px">{{ n.id }}</td>
              <td><span class="badge" :style="{color: nodeColor(n.state)}">{{ n.state }}</span></td>
              <td style="font-size:11px;color:var(--muted)">{{ (n.depends_on || []).join('、') || '—' }}</td>
              <td style="font-size:11px">{{ n.lease_owner || '—' }}</td>
            </tr>
          </tbody>
        </table>
        <p v-if="graphEdges.length" style="color:var(--muted);font-size:11px;margin:6px 0 0">依赖边：{{ graphEdges.join('　') }}</p>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 §4）：任务中心——真实数据（detail.subtasks + stage_states）
import { ref, computed, onMounted } from 'vue'
import { projects } from '../stores/projects.js'
import { taskGraphAPI } from '../api/client.js'
import { fmtDateTime, STAGE_NAMES } from '../labels.js'

const loading = ref(false), q = ref(''), stF = ref(''), stageF = ref('')
const subtasks = computed(() => projects.detail?.subtasks || [])
// v10.0.1（P1-05）：真实 DAG 快照接线（GET /task-graph/{stage}）
const graphNodes = ref([]), graphEdges = ref([])
async function loadGraph() {
  if (!projects.currentId) return
  try {
    const g = await taskGraphAPI.get(projects.currentId, 's1')
    graphNodes.value = g?.nodes || []
    graphEdges.value = g?.edges || []
  } catch { graphNodes.value = []; graphEdges.value = [] }
}
function nodeColor(st) {
  return { SUCCEEDED: 'var(--green)', RUNNING: 'var(--accent2)', FAILED: 'var(--red)',
    BLOCKED: 'var(--gold)', CANCELLED: 'var(--muted)', READY: 'var(--cyan)', PENDING: 'var(--muted)' }[st] || 'var(--text2)'
}
const states = ['created', 'running', 'waiting', 'finished', 'failed']
const filtered = computed(() => {
  let out = subtasks.value
  if (stF.value) out = out.filter(t => t.status === stF.value)
  if (stageF.value) out = out.filter(t => t.stage === stageF.value)
  const kw = q.value.trim().toLowerCase()
  if (kw) out = out.filter(t => [t.title, t.detail].some(v => String(v || '').toLowerCase().includes(kw)))
  return out
})
const runningCount = computed(() =>
  subtasks.value.filter(t => t.status === 'running').length +
  projects.stageEntries.filter(([, s]) => s.status === 'running').length)

function stageCN(s) {
  return { pending: '待执行', running: '执行中', finished: '已完成', failed: '失败', skipped: '已跳过', paused: '已暂停' }[s] || s
}
function taskCN(s) {
  return { created: '已创建', running: '执行中', waiting: '等待中', finished: '已完成', failed: '失败' }[s] || s
}
function taskColor(s) {
  return { running: 'var(--green)', finished: 'var(--accent2)', failed: 'var(--red)', waiting: 'var(--gold)' }[s] || 'var(--text2)'
}
async function refresh() {
  if (!projects.currentId) return
  loading.value = true
  try {
    await projects.select(projects.currentId)
    await loadGraph()
  } finally { loading.value = false }
}
onMounted(refresh)
</script>

<style scoped>
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.sec-title{font-weight:600;font-size:13px;margin-bottom:10px}
.stage-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(110px,1fr));gap:8px}
.stage-cell{border:1px solid var(--border);border-radius:var(--r-md);padding:8px;text-align:center}
.stage-cell.running{border-color:var(--green);box-shadow:inset 0 0 0 1px var(--green)}
.stage-cell.finished{border-color:var(--accent2)}
.stage-cell.failed{border-color:var(--red)}
.stage-name{font-size:12px;font-weight:600}
.stage-status{font-size:11px;color:var(--muted);margin-top:3px}
.card.pending{border-style:dashed}
</style>
