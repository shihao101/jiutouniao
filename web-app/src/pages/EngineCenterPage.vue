<template>
  <div class="page">
    <div class="pagehead"><h2>引擎中心</h2><span class="sub">五大引擎契约与阶段路由（EngineRegistry 单一事实源）</span>
      <span class="flex1"></span>
      <button class="small" @click="refresh" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div class="sec-title">引擎契约与主责阶段</div>
        <table class="grid">
          <thead><tr><th>引擎</th><th>职责</th><th>主责阶段</th><th>真实业务数据</th><th>子任务</th><th>执行状态</th></tr></thead>
          <tbody>
            <tr v-for="e in engines" :key="e.id">
              <td><b>{{ e.id }}</b><div style="color:var(--muted);font-size:11px">{{ e.name }}</div></td>
              <td style="font-size:12px;color:var(--text2)">{{ e.duty }}</td>
              <td><span class="chip" v-for="s in e.stages" :key="s">{{ s }}</span></td>
              <td style="font-size:11.5px">
                <template v-if="e.id === 'asset'">
                  <router-link to="/assets" class="lnk">资产 {{ detail.assets?.length || 0 }} 条</router-link>
                </template>
                <template v-else-if="e.id === 'strategy'">
                  <span>覆盖单元 {{ projects.coverage.length }} 条</span>
                </template>
                <template v-else-if="e.id === 'verification'">
                  <router-link to="/findings" class="lnk">发现 {{ detail.findings?.length || 0 }} 条</router-link>
                  <span style="color:var(--muted)"> · </span>
                  <router-link to="/evidence" class="lnk">证据 {{ detail.evidence?.length || 0 }} 条</router-link>
                </template>
                <template v-else-if="e.id === 'attackpath'">
                  <!-- v10.1：攻击路径图已由 E4 缝合产出，报告页承载视图 -->
                  <router-link to="/report" class="lnk">攻击路径图（报告页查看）</router-link>
                </template>
                <template v-else>
                  <router-link to="/report" class="lnk">S8 报告</router-link>
                </template>
              </td>
              <td>{{ subtaskCount(e.id) }}</td>
              <td><span class="badge" :style="{color: engineRunColor(e.id)}">{{ engineRunLabel(e.id) }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="card pending">
        <div class="sec-title" style="color:var(--gold)">引擎运行指标 · 待接入</div>
        <p style="color:var(--muted);font-size:12.5px;margin:4px 0">
          Plan/Execute/Validate 四方法契约与 Registry 路由已投产（v9.9.1）；引擎级耗时/成功率只读接口尚未开放，
          本区块标记为待接入（方案 §53：不得伪造业务完成状态）。当前执行状态列由子任务真实状态推导。
        </p>
      </div>
      <!-- v10.1：E4 攻击路径图（黑板事实缝合产出，report.md 同源数据；无图时如实不渲染） -->
      <div class="card" v-if="graphSvg">
        <div class="sec-title">攻击路径图（E4 攻击路径引擎产出）</div>
        <AppGraph :svg="graphSvg" />
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 UI-04）：引擎中心——契约展示（与 stageEngineOwner 归并表一致）
// + 真实业务数据入口（资产/覆盖/发现/证据计数与跳转，来自 detail/coverage 真实接口）；
// 引擎指标接口开放后替换待接入块。
import { ref, computed, onMounted, watch } from 'vue'
import { projects } from '../stores/projects.js'
import { reportAPI } from '../api/client.js'
import { sanitizeSvg } from '../utils/sanitizeSvg.js'
import AppGraph from '../components/ui/AppGraph.vue'

// v10.1：E4 攻击路径图加载（与报告页同一数据源 deliverables/attack-graph.svg；先查清单再取内容防 404 噪声）
const graphSvg = ref('')
async function loadGraph() {
  graphSvg.value = ''
  if (!projects.currentId) return
  try {
    const files = await reportAPI.files(projects.currentId, 'deliverables').catch(() => [])
    if (!(files || []).some(f => f.path === 'deliverables/attack-graph.svg')) return
    const j = await reportAPI.file(projects.currentId, 'deliverables/attack-graph.svg').catch(() => ({}))
    graphSvg.value = sanitizeSvg(j.content || '')
  } catch (e) {}
}
watch(() => projects.currentId, loadGraph)

const loading = ref(false)
const subtasks = computed(() => projects.detail?.subtasks || [])
const detail = computed(() => projects.detail || {})

// 与 internal/engine/v910_engines.go stageEngineOwner 一致（§三 归并表）
const engines = [
  { id: 'asset', name: 'E1 资产引擎', duty: '资产测绘/端点归一（DomainRepository 写回）', stages: ['s1', 's2'] },
  { id: 'strategy', name: 'E2 策略引擎', duty: '攻击面决策/覆盖度下发（下游任务生成）', stages: ['s3'] },
  { id: 'verification', name: 'E3 验证引擎', duty: '漏洞验证/动作执行（PEP+Permit 消费）', stages: ['s4', 's5'] },
  { id: 'attackpath', name: 'E4 攻击路径引擎', duty: '攻击图构建/横向路径推理', stages: ['s6', 's7'] },
  { id: 'reporting', name: 'E5 报告引擎', duty: '报告统计/交付物汇总', stages: ['s8'] },
]

function subtaskCount(id) {
  return subtasks.value.filter(t => engines.find(e => e.id === id)?.stages.includes(t.stage)).length
}
function engineState(id) {
  const sts = subtasks.value.filter(t => engines.find(e => e.id === id)?.stages.includes(t.stage))
  if (sts.some(t => t.status === 'running')) return 'running'
  if (sts.some(t => t.status === 'failed')) return 'failed'
  if (sts.length && sts.every(t => t.status === 'finished')) return 'finished'
  return sts.length ? 'waiting' : 'idle'
}
function engineRunColor(id) {
  return { running: 'var(--green)', failed: 'var(--red)', finished: 'var(--accent2)', waiting: 'var(--gold)' }[engineState(id)] || 'var(--muted)'
}
function engineRunLabel(id) {
  return { running: '执行中', failed: '有失败', finished: '已完成', waiting: '等待中' }[engineState(id)] || '未参与'
}
async function refresh() {
  if (!projects.currentId) return
  loading.value = true
  try {
    await projects.select(projects.currentId)
    await projects.loadCoverage()
  } finally { loading.value = false }
}
onMounted(() => { refresh(); loadGraph() })
</script>

<style scoped>
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.sec-title{font-weight:600;font-size:13px;margin-bottom:10px}
.card.pending{border-style:dashed}
.lnk{color:var(--accent2);text-decoration:none}
.lnk:hover{text-decoration:underline}
</style>
