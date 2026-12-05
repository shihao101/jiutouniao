<template>
  <div class="page">
    <div v-if="!projects.current" class="empty">选择项目后显示仪表盘</div>
    <template v-else-if="!projects.detail">
      <div class="skeleton" style="height:96px;margin-bottom:14px"></div>
      <div class="stats">
        <div v-for="i in 9" :key="i" class="skeleton" style="height:78px"></div>
      </div>
    </template>
    <template v-else>
      <div class="pagehead"><h2>仪表盘</h2><span class="sub">{{ projects.current.id }} · {{ projects.current.test_type || '黑盒' }} · {{ projects.current.execution_profile || 'production_safe' }}</span></div>
      <!-- v8.4.0 T9 格局重构；v10.1 企业风：横幅单行化（编号/工作区本页唯一展示点，runtime 只在运行态势条）
           v10.1.1：两行全显——目标长 URL 有 title 提示，工作区说明不截断 -->
      <div class="ov-banner">
        <div class="ov-row">
          <span class="sigil-mini">九</span><b class="mono">{{ projects.current.id }}</b>
          <span class="ov-target ellipsis" :title="projects.current.target">{{ projects.current.target }}</span>
        </div>
        <div class="ov-ws mono" :title="'容器内 /app/projects/' + projects.current.id + '/'">工作区 projects/{{ projects.current.id }}/（导入 APP / 小程序包放入此目录，智能体下一轮自动可见）</div>
      </div>
      <!-- v8.5.0 方案v2 §2.7：存量项目 ROE 红线一次性单击确认——创建未置位的项目在此收口 -->
      <div v-if="needsRoeAck" class="ov-banner" style="border:1px solid var(--state-warn,#d97706)">
        <div class="ov-id"><b>ROE 红线四要素待确认</b><span class="hint">确认前命令通道保持拦截——①测试范围 ②禁止项 ③频率限制 ④数据边界</span></div>
        <div class="ov-meta ellipsis" :title="projects.current.roe || ''">{{ projects.current.roe || '（项目未填写 ROE 全文——请在创建记录中核对）' }}</div>
        <div class="ov-ws"><button class="small" :disabled="roeAcking" @click="confirmRoeAck">{{ roeAcking ? '确认中…' : '我已核对书面授权与四要素——单击确认并放行命令通道' }}</button></div>
      </div>

      <div class="sec-label">火力层 <span class="sec-hint">发现/审批/覆盖前置</span></div>
      <div class="kpis">
        <AppStat v-for="s in statListFire" :key="s.label" :value="s.value" :label="s.label" :tone="s.tone" :icon="s.icon" :meta="s.meta" />
      </div>

      <div class="sec-label">运行态势 <span class="sec-hint">阶段进度上移</span></div>
      <div class="stat-strip">
        <span v-for="s in statListRun" :key="s.label" class="strip-item" :style="{ color: s.tone === 'warn' ? 'var(--state-run)' : s.tone === 'energy' ? 'var(--energy)' : 'var(--text)' }">
          <span class="strip-v">{{ s.value }}</span>
          <span class="strip-k">{{ s.label }}</span>
        </span>
      </div>

      <div class="two-col">
        <div class="col-main">
          <AppCard title="阶段进度" :icon="ListChecks">
            <div v-for="[sid, st] in projects.stageEntries" :key="sid" class="stage-row">
              <div class="stage-head">
                <span><AppBadge :status="st.status" :text="STATUS_CN[st.status] || st.status" :dot="st.status === 'running'" />
                  {{ sid.startsWith('spec') ? '专项' : '阶段' }} {{ sid.replace(/^s/, '').replace('spec', '') }} · {{ STAGE_NAMES[sid] || sid }}</span>
                <span class="hint">{{ dur(st) }}<template v-if="(st.deliverables || []).length"> · 产出 {{ st.deliverables.length }}</template></span>
              </div>
              <div class="stage-bar"><i :style="{ width: stageBarPct(st) + '%', background: st.status === 'running' ? 'var(--energy)' : st.status === 'done' ? 'var(--accent)' : 'var(--bg3)' }"></i></div>
            </div>
          </AppCard>
          <div class="chart-pair">
            <AppCard title="漏洞等级分布" :icon="Bug">
              <AppChart v-if="sevRows.length" :option="sevChart" height="190px" aria-label="漏洞等级分布环形图" />
              <div v-else class="empty">暂无漏洞</div>
            </AppCard>
            <AppCard title="命令风险分布" :icon="ShieldAlert">
              <AppChart v-if="riskRows.length" :option="riskChart" height="190px" aria-label="命令风险分布环形图" />
              <div v-else class="empty">暂无命令执行</div>
            </AppCard>
          </div>
          <AppCard title="阶段耗时（分钟）" :icon="Timer">
            <AppChart v-if="stageChart" :option="stageChart" height="200px" aria-label="阶段耗时条形图" />
            <div v-else class="empty">暂无阶段数据</div>
          </AppCard>
        </div>
        <div class="col-side">
          <AppCard title="最近活动" :icon="Activity">
            <div v-if="!(projects.detail?.timeline || []).length" class="empty">暂无活动</div>
            <div v-for="t in (projects.detail?.timeline || []).slice(-9).reverse()" :key="t.id" class="kv-row">
              <span class="act-ic"><component :is="actIcon(t)" :size="14" /></span>
              <span class="ellipsis" style="flex:1" :title="t.event + '：' + t.detail">{{ t.event }}：{{ t.detail }}</span>
              <span class="hint">{{ fmtTime(t.created_at) }}</span>
            </div>
          </AppCard>
          <details class="opt cost-fold">
            <summary class="cost-sum">成本明细（运维视图）<span class="hint"> · 阶段×调用种类 Top</span></summary>
            <div class="cost-body">
              <div v-if="!usageTop.length" class="hint">暂无调用明细</div>
              <table v-else class="mono">
                <thead><tr><th scope="col">阶段|种类</th><th scope="col" class="n">调用</th><th scope="col" class="n">输入 tok</th><th scope="col" class="n">输出 tok</th><th scope="col" class="n">合计</th></tr></thead>
                <tbody>
                  <tr v-for="r in usageTop" :key="r.key">
                    <td>{{ r.stage }}|{{ r.kind }}</td><td class="n">{{ r.calls }}</td>
                    <td class="n">{{ r.in_tokens.toLocaleString() }}</td><td class="n">{{ r.out_tokens.toLocaleString() }}</td>
                    <td class="n"><b>{{ r.total_tokens.toLocaleString() }}</b></td>
                  </tr>
                </tbody>
              </table>
              <div class="hint">明细共 {{ usageTotalCalls }} 行；辅助调用（reflect/mentor/summary）走 aux 档分账</div>
            </div>
          </details>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Bug, ShieldAlert, ListChecks, Activity, FolderKanban, Timer, CircleCheck, Boxes, Gauge, TerminalSquare, Hourglass, Database, Award, Coins } from 'lucide-vue-next'
import AppCard from '../components/ui/AppCard.vue'
import AppStat from '../components/ui/AppStat.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppChart from '../components/ui/AppChart.vue'
import { projects } from '../stores/projects.js'
import { api } from '../api.js'
import { STATUS_CN, STAGE_NAMES, fmtTime, sevBase } from '../labels.js'

const now = ref(Date.now())
let tick = null
onMounted(() => {
  tick = setInterval(() => { now.value = Date.now() }, 1000) // v2.6：运行时长每秒刷新
  if (projects.currentId && !projects.detail) projects.select(projects.currentId)
  if (projects.currentId) projects.loadBoard(projects.currentId).catch(() => {}) // v3.7.0 黑板/战利品计数
})
onUnmounted(() => clearInterval(tick))

// v8.3.0 C1：调用分账「成本大头」视图——阶段|种类聚合 Top（定位输入/输出大头，辅助调用降档效果可观测）
const usageTop = ref([])
const usageTotalCalls = ref(0)
async function loadUsageTop() {
  if (!projects.currentId) return
  try {
    // v8.3.1 修复：裸 fetch 未带 Authorization 恒 401（审计 P0）——改用统一 api() 封装
    const d = await api(`/api/projects/${projects.currentId}/usage-calls/top`)
    usageTop.value = d.rows || []
    usageTotalCalls.value = d.calls_total || 0
  } catch { /* 静默降级：视图为增强件，不阻塞仪表盘 */ }
}
onMounted(loadUsageTop)

// v2.6：任务运行时长（XhYmZs）——运行中实时递增，终态冻结为总耗时；旧项目回退 created_at
function fmtDur(ms) {
  const s = Math.max(0, Math.floor(ms / 1000))
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), ss = s % 60
  return (h ? h + 'h' : '') + m + 'm' + ss + 's'
}
// v5.9.3：阶段耗时统一口径——首页总时长、「阶段耗时（分钟）」图、阶段列表右侧耗时共用本函数，
// 三处严格对账。阶段区间 = started_at →（ended_at || status=running ? now : last_active_at）；
// 未运行阶段（skipped/未跑）计 0；failed/killed 收口时间由引擎 v5.9.3 起统一落盘（endStageRun）。
function stageMs(st, at) {
  if (!st.started_at) return 0
  const a = new Date(st.started_at).getTime()
  let b
  if (st.ended_at) b = new Date(st.ended_at).getTime()
  else if (st.status === 'running') b = at
  else b = st.last_active_at ? new Date(st.last_active_at).getTime() : a
  return Math.max(0, b - a)
}
// v8.5.0 方案v2 §2.7：存量项目 ROE 一次性确认——已授权且未置位时间戳时显示横幅
const needsRoeAck = computed(() => !!(projects.current && projects.current.authorized && !projects.current.roe_acknowledged_at))
const roeAcking = ref(false)
async function confirmRoeAck() {
  if (!projects.currentId || roeAcking.value) return
  roeAcking.value = true
  try {
    await api('/api/projects/' + projects.currentId + '/roe-ack', 'POST')
    await projects.refresh()
  } catch (e) { /* 失败提示交给全局错误通道 */ }
  roeAcking.value = false
}

const runtime = computed(() => {
  const p = projects.detail?.project
  if (!p || (!p.started_at && !p.created_at)) return null
  // v5.9.3：总时长 = 各阶段耗时之和（与「阶段耗时」图同一口径，不再显示第二个「纯工作」时间）；
  // done 判定以项目状态为准——重跑残留 finished_at 的历史项目不再被冻结
  // （实证：光宇游戏项目 status=running 而 finished_at 残留上次收口，首页显示 36m14s 且真实已跑 2h+）。
  let ms = 0
  for (const [, st] of projects.stageEntries) ms += stageMs(st, now.value)
  if (ms <= 0) return null
  return { text: fmtDur(ms), done: ['done', 'failed', 'killed'].includes(p.status) }
})

// v8.4.0 T9：statList 拆两组——火力（发现/审批/进度/覆盖）前置，运行态势随后
const statList = computed(() => {
  const d = projects.detail; if (!d) return { fireItems: [], runItems: [] }
  const ss = projects.stageEntries
  const done = ss.filter(([, s]) => s.status === 'done').length
  const run = ss.filter(([, s]) => s.status === 'running').length
  const cmds = (d.evidence || []).filter(e => e.type === 'command' || e.type === 'hexstrike')
  const aps = (d.approvals || []).filter(a => a.status === 'pending').length
  const u = d.usage || {}
  const cov = projects.coverage
  const findings = (d.findings || []).length
  const high = (d.findings || []).filter(f => sevBase(f.severity) === '高').length
  // v8.4.0 T9：KPI 分两组——火力（发现/审批/进度/覆盖）前置，运行态势随后
  // v10.1：KPI meta 次行（风险摘要）
  const covVuln = cov.filter(c => c.status === 'vulnerable').length
  const covFollow = cov.filter(c => c.status === 'needs_follow_up').length
  const confirmed = (d.findings || []).filter(f => f.confidence === '确证').length
  const runStages = ss.filter(([, s]) => s.status === 'running').map(([k]) => (STAGE_NAMES[k] || k))
  const fireItems = [
    { label: '阶段进度', value: `${done}/${ss.length}${run ? `（${run} 运行中）` : ''}`, tone: run ? 'warn' : 'ok', icon: ListChecks,
      meta: runStages.length ? `${runStages.join('、')} 运行中` : '流水线空闲' },
    { label: '漏洞', value: findings, tone: high ? 'energy' : (findings ? 'warn' : 'ok'), icon: Bug,
      meta: findings ? `高危 ${high} · 确证 ${confirmed}` : '暂无登记' },
    { label: '覆盖单元', value: cov.length ? `${cov.filter(c => !['needs_follow_up', 'skipped'].includes(c.status)).length}/${cov.length}` : '—', tone: 'block', icon: Gauge,
      meta: cov.length ? `存在漏洞 ${covVuln} · 待跟进 ${covFollow}` : '尚未登记覆盖' },
    { label: '待审批', value: aps, tone: aps ? 'energy' : 'ok', icon: Hourglass,
      meta: aps ? `${aps} 单待人工批准` : '队列空闲' },
  ]
  const runItems = [
    { label: '运行时长', value: runtime.value ? (runtime.value.done ? '⏱ ' : '▶ ') + runtime.value.text : '—', tone: 'info', icon: Timer },
    { label: '资产', value: (d.assets || []).length, tone: 'info', icon: Boxes },
    { label: '命令执行', value: cmds.length, tone: 'neutral', icon: TerminalSquare },
    { label: '黑板事实', value: (projects.facts || []).length, tone: 'neutral', icon: Database },
    { label: '战利品', value: (projects.loot || []).length, tone: (projects.loot || []).length ? 'ok' : 'neutral', icon: Award },
    { label: 'Token', value: u.total_tokens ? u.total_tokens.toLocaleString() : '—', tone: 'info', icon: Coins },
    { label: '估算成本', value: '$' + projects.cost(), tone: 'info', icon: Coins },
  ]
  return { fireItems, runItems }
})
const statListFire = computed(() => statList.value.fireItems)
const statListRun = computed(() => statList.value.runItems)
const sevRows = computed(() => {
  const c = { '高': 0, '中': 0, '低': 0, '信息': 0 }
  for (const f of (projects.detail?.findings || [])) { const k = sevBase(f.severity); c[k] = (c[k] || 0) + 1 }
  return rows(c, { '高': 'var(--red)', '中': 'var(--gold)', '低': 'var(--accent2)', '信息': 'var(--muted)' })
})
const riskRows = computed(() => {
  const c = {}
  for (const e of (projects.detail?.evidence || [])) if (e.type === 'command' || e.type === 'hexstrike') { const r = e.risk || '未分级'; c[r] = (c[r] || 0) + 1 }
  return rows(c, { L0: 'var(--green)', L1: 'var(--gold)', L2: 'var(--red)', FORBIDDEN: 'var(--purple)' }) // v8.3.2 C7：FORBIDDEN 双色统一（图例与环同紫）
})
// P1 图表 option（ECharts 双主题经 AppChart 统一注入文本/tooltip 色）
// v8.3.3 Bug②（用户实报环图全黑）：ECharts canvas 渲染器无法解析 var() 字符串——
// 渲染时从 computed style 解析为具体色值（AppChart watch theme 重渲染 → 主题跟随保留）
const cssv = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim()
const CHART_COLORS = () => ({ '高': cssv('--state-danger') || '#d25454', '中': cssv('--state-run') || '#c99532', '低': cssv('--state-info') || '#4d8fd0', '信息': cssv('--muted') || '#7e90a0' })
const sevChart = computed(() => ({
  tooltip: { trigger: 'item', formatter: '{b}：{c} 条（{d}%）' },
  legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { fontSize: 11 } },
  series: [{
    type: 'pie', radius: ['46%', '72%'], center: ['50%', '42%'],
    itemStyle: { borderColor: 'rgba(0,0,0,0)', borderWidth: 2 },
    label: { show: false }, emphasis: { scaleSize: 6 },
    data: sevRows.value.map(r => ({ name: r.k, value: r.v, itemStyle: { color: CHART_COLORS()[r.k] || r.color } })),
  }],
}))
const RISK_COLORS = () => ({ L0: cssv('--green') || '#2ba871', L1: cssv('--gold') || '#c99532', L2: cssv('--red') || '#d25454', FORBIDDEN: cssv('--purple') || '#8f7ae0', '未分级': cssv('--muted') || '#7e90a0' }) // v8.3.3 Bug②：canvas 兼容解析
const riskChart = computed(() => ({
  tooltip: { trigger: 'item', formatter: '{b}：{c} 次（{d}%）' },
  legend: { bottom: 0, icon: 'circle', itemWidth: 8, textStyle: { fontSize: 11 } },
  series: [{
    type: 'pie', radius: ['46%', '72%'], center: ['50%', '42%'],
    itemStyle: { borderColor: 'rgba(0,0,0,0)', borderWidth: 2 },
    label: { show: false },
    data: riskRows.value.map(r => ({ name: r.k, value: r.v, itemStyle: { color: RISK_COLORS()[r.k] || r.color } })),
  }],
}))
const stageChart = computed(() => {
  const nowMs = now.value
  const items = projects.stageEntries.map(([sid, st]) => {
    if (!st.started_at) return null
    // v5.9.4：与总时长同口径（stageMs）；1 位小数分钟（0.1 分=6000ms）——条形求和可与总时长精确对账
    // （v5.9.3 误写 ms/100/10 得到的是秒，图上数值放大 60 倍：9.5 分钟显示成 570 分）
    const m = Math.max(0.1, Math.round(stageMs(st, nowMs) / 6000) / 10)
    return { name: (STAGE_NAMES[sid] || sid), value: m, running: st.status === 'running' }
  }).filter(Boolean)
  if (!items.length) return null
  return {
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: ps => `${ps[0].name}：${ps[0].value} 分${ps[0].data.running ? '（运行中…）' : ''}` },
    grid: { left: 96, right: 46, top: 8, bottom: 20 },
    xAxis: { type: 'value', axisLabel: { fontSize: 10 }, splitLine: { lineStyle: { opacity: .25 } } },
    yAxis: { type: 'category', inverse: true, data: items.map(i => i.name), axisLabel: { fontSize: 11 }, axisTick: { show: false } },
    series: [{
      type: 'bar', barWidth: 12,
      data: items.map(i => ({ value: i.value, running: i.running, itemStyle: { color: i.running ? (cssv('--state-run') || '#c99532') : (cssv('--state-info') || '#4d8fd0'), borderRadius: [0, 6, 6, 0] } })),
    }],
  }
})
// v10.1：最近活动图标（事件关键词匹配，与时间线四色着色同一解释口径）
function actIcon(t) {
  const s = (t.event || '') + (t.detail || '')
  if (/发现|漏洞|RCE|确证/.test(s)) return Bug
  if (/审批|工单|Permit|批准/.test(s)) return Hourglass
  if (/黑板|事实/.test(s)) return Database
  if (/战利品|凭据/.test(s)) return Award
  if (/阶段|收口|门|对账/.test(s)) return CircleCheck
  return Activity
}
function rows(c, colors) {  const vals = Object.values(c); const max = Math.max(...vals, 1)
  return Object.entries(c).filter(([, v]) => v > 0).map(([k, v]) => ({ k, v, pct: Math.max(4, v / max * 100), color: colors[k] || 'var(--accent2)' }))
}
// v8.4.0 T9b：阶段耗时占比条（与 dur 同口径）
function stageBarPct(st) {
  const ms = stageMs(st, now.value)
  const max = Math.max(...projects.stageEntries.map(([, x]) => stageMs(x, now.value)), 1)
  return Math.round((ms / max) * 100)
}
function dur(st) {
  if (!st.started_at) return '—'
  const m = Math.round(stageMs(st, now.value) / 60000) // v5.9.3：与总时长/图表同口径
  return m >= 60 ? `${Math.floor(m / 60)}h${m % 60}m` : m + 'm'
}
</script>

<style scoped>
/* v8.4.0 T9 玄青作战台 Dashboard 骨架；v10.1 企业风——横幅单行/KPI 卡/图标化活动 */
.ov-banner{display:flex;flex-direction:column;gap:5px;background:var(--bg2);border:1px solid var(--border);
  border-left:3px solid var(--accent);border-radius:var(--r-md);padding:12px 16px;margin-bottom:16px}
html[data-theme='light'] .ov-banner{border-left-color:var(--accent)}
.ov-row{display:flex;align-items:center;gap:10px;min-width:0}
.ov-target{font-size:12.5px;color:var(--text2);flex:1;min-width:0}
.ov-ws{color:var(--muted);font-size:11px;word-break:break-all}
.sigil-mini{width:20px;height:20px;border-radius:5px;display:grid;place-items:center;
  background:linear-gradient(135deg,var(--brand-strong),var(--brand-deep));color:#fff;font-size:11px;font-weight:800;flex-shrink:0}
.sec-label{font-size:11px;font-weight:700;letter-spacing:.12em;color:var(--muted);
  margin:16px 0 8px;display:flex;align-items:center;gap:8px}
.sec-label::after{content:"";flex:1;height:1px;background:var(--border)}
/* v10.1 KPI 卡（icon 角标+数字+标签+meta，结构在 AppStat 内） */
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
/* 运行态势紧凑摘要条（7 卡 → 1 条，密度提升） */
.stat-strip{display:flex;gap:0;background:var(--bg2);border:1px solid var(--border);
  border-radius:var(--r-md);padding:10px 6px;margin-bottom:16px;flex-wrap:wrap}
.strip-item{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;
  padding:2px 10px;border-right:1px solid var(--border);min-width:90px}
.strip-item:last-child{border-right:0}
.strip-v{font-size:15px;font-weight:650;font-variant-numeric:tabular-nums}
.strip-k{font-size:10.5px;color:var(--muted)}
/* 双图并排 */
.chart-pair{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
@media (max-width:1100px){.chart-pair{grid-template-columns:1fr}}
/* 阶段进度条 */
.stage-row{padding:6px 0}
.stage-head{display:flex;justify-content:space-between;gap:10px;font-size:12.5px;margin-bottom:4px}
.stage-bar{height:5px;border-radius:4px;background:var(--bg3);overflow:hidden}
.stage-bar i{display:block;height:100%;border-radius:4px;transition:width .3s ease}
.two-col{display:grid;grid-template-columns:1.55fr 1fr;gap:12px;align-items:start}
.col-side .cost-fold{margin-top:12px}
.cost-sum{cursor:pointer;font-size:12.5px;color:var(--text2);font-weight:600}
.cost-sum:hover{color:var(--text)}
.cost-body{margin-top:10px;font-size:12px}
.cost-body table{width:100%;border-collapse:collapse}
.cost-body th,.cost-body td{padding:5px 8px;border-bottom:1px solid var(--border);font-size:11.5px}
.kv-row{display:flex;justify-content:space-between;gap:10px;padding:5px 2px;font-size:12.5px}
.act-ic{color:var(--muted);flex-shrink:0;display:grid;place-items:center;margin-top:2px}
.kv-row .k{color:var(--muted)}
.hint{color:var(--muted);font-size:var(--fs-xs)}
.ellipsis{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* v8.4.0 T9 修复：双列维持到 1100px（半屏+缩放场景不再塌单列）；1100 以下才折单列；
   主列卡片加 min-width 防「阶段徽章竖排」窄栏形态 */
@media (min-width:1600px){.kpis{grid-template-columns:repeat(4,1fr)}}
@media (max-width:1400px){.kpis{grid-template-columns:repeat(2,1fr)}}
@media (max-width:1100px){.two-col{grid-template-columns:1fr}}
@media (max-width:900px){.kpis{grid-template-columns:1fr}.chart-pair{grid-template-columns:1fr}}
.col-main{min-width:0}
.col-side{min-width:0}
</style>
