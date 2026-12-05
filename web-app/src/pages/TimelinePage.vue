<template>
  <div class="page">
      <div class="pagehead"><h2>时间线</h2><span class="sub">按阶段分组 · 事件类型着色</span></div>
    <!-- v10.1：事件类型四色图例（与行着色同一口径） -->
    <div class="tl-legend">
      <span class="lg"><span class="sw" style="background:var(--red)"></span>发现/漏洞</span>
      <span class="lg"><span class="sw" style="background:var(--gold)"></span>审批/许可</span>
      <span class="lg"><span class="sw" style="background:var(--state-info)"></span>门/拦截/对账</span>
      <span class="lg"><span class="sw" style="background:var(--muted)"></span>普通事件</span>
    </div>
    <div v-if="!projects.current" class="empty">选择项目后显示时间线</div>
    <template v-else-if="!projects.detail">
      <div class="skeleton" style="height:32px;margin:10px 0 6px"></div>
      <div v-for="i in 3" :key="i" class="skeleton" style="height:26px;margin-bottom:5px"></div>
      <div class="skeleton" style="height:32px;margin:14px 0 6px"></div>
      <div v-for="i in 3" :key="'b'+i" class="skeleton" style="height:26px;margin-bottom:5px"></div>
    </template>
    <template v-else>
      <div v-if="!grouped.length" class="empty">暂无事件</div>
      <template v-for="g in grouped" :key="g.stage">
        <!-- v8.4.0 T8：阶段分组标题（徽章+条数） -->
        <div class="stage-h">
          <span class="badge" :class="g.status"><span class="dot"></span>{{ g.stage }} {{ STAGE_NAMES[g.stage] || '' }}</span>
          <span>{{ g.items.length }} 条事件</span>
          <span class="mono" style="margin-left:auto">{{ g.span }}</span>
        </div>
        <div v-for="t in g.items" :key="t.id" class="tl-row" :class="evClass(t)">
          <span class="t">{{ fmtTime(t.created_at) }}</span>
          <span class="e"><i></i>{{ t.event }}</span>
          <span class="d">{{ t.detail }}</span>
        </div>
      </template>
      <AppPager v-model:page="page" :pages="pages" :total="rows.length" />
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted } from 'vue'
import { usePager } from '../composables/usePager.js'
import AppPager from '../components/ui/AppPager.vue'
import { projects } from '../stores/projects.js'
import { fmtTime, STAGE_NAMES } from '../labels.js'
onMounted(() => { if (projects.currentId && !projects.detail) projects.select(projects.currentId) })
// v8.4.1 I1：分页逻辑统一（usePager 组合式）
const rows = computed(() => projects.detail?.timeline || [])
const { page, pages, paged } = usePager(rows, 50)
// v8.4.0 T8：按阶段分组 + 事件类型着色（发现=红/审批=金/门与阶段=蓝/普通=灰）
const evClass = (t) => {
  const s = (t.event || '') + (t.detail || '')
  if (/RCE|确证|发现|findings|漏洞/.test(s)) return 'ev-finding'
  if (/审批|批准|工单/.test(s)) return 'ev-approve'
  if (/门|拦截|评审|护栏|对账/.test(s)) return 'ev-gate'
  return 'ev-normal'
}
const grouped = computed(() => {
  const by = new Map()
  for (const t of paged.value) {
    const st = (t.stage || 'chat').toLowerCase()
    if (!by.has(st)) by.set(st, [])
    by.get(st).push(t)
  }
  const out = []
  for (const [st, items] of by) {
    const se = projects.stageEntries?.find?.(([k]) => k === st)
    const status = se ? (se[1].status === 'done' ? 'done' : se[1].status === 'running' ? 'running' : '') : ''
    const times = items.map(x => fmtTime(x.created_at)).filter(Boolean)
    out.push({ stage: st, status, items, span: times.length ? times[0] + ' → ' + times[times.length-1] : '' })
  }
  return out
})
</script>

<style scoped>
/* v8.4.0 T8：时间线分组与事件着色；v10.1 图例 */
.tl-legend{display:flex;gap:14px;margin-bottom:4px;flex-wrap:wrap}
.tl-legend .lg{display:flex;align-items:center;gap:6px;font-size:var(--fs-xs);color:var(--text2)}
.tl-legend .sw{width:8px;height:8px;border-radius:50%}
.stage-h{display:flex;align-items:center;gap:9px;padding:9px 12px;margin:10px 0 4px;
  background:var(--bg3);border-radius:6px;font-size:12.5px;font-weight:600}
html[data-theme='light'] .stage-h{background:var(--bg3)}
.stage-h .mono{color:var(--muted);font-size:11.5px;font-weight:400}
.tl-row{display:flex;gap:10px;padding:7px 12px;font-size:12.5px;border-left:2px solid var(--border);
  margin-left:18px;align-items:baseline;transition:background .12s ease}
.tl-row:hover{background:var(--bg3)}
.tl-row .t{color:var(--muted);font-size:11.5px;min-width:70px;font-family:ui-monospace,SFMono-Regular,monospace}
.tl-row .e{display:inline-flex;align-items:center;gap:6px;min-width:230px}
.tl-row .e i{width:7px;height:7px;border-radius:50%;flex:none;background:var(--muted)}
.tl-row .d{color:var(--text2);word-break:break-all;flex:1}
.tl-row.ev-finding i{background:var(--red);box-shadow:0 0 6px rgba(255,107,94,.5)}
.tl-row.ev-approve i{background:var(--energy,#ffb648)}
.tl-row.ev-gate i{background:var(--state-info)}
</style>
