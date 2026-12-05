<template>
  <div class="page">
    <div class="pagehead"><h2>证据中心</h2><span class="sub">执行留痕统一投影（command/file/finding/approval/stage，含 Permit 消费审计 approved_by=permit-gate）</span>
      <span class="flex1"></span>
      <span class="chip" v-if="rows.length">共 {{ rows.length }} 条</span>
      <button class="small" @click="refresh" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <!-- v10.1 统一列表模式：类型筛选 pill + 每页 20 条 -->
        <div class="toolbar" style="margin-bottom:0">
          <span class="type-pill" :class="{ on: flt === 'all' }" @click="flt = 'all'">全部 <span class="n">{{ rows.length }}</span></span>
          <span v-for="t in types" :key="t" class="type-pill" :class="{ on: flt === t }" @click="flt = flt === t ? 'all' : t">
            {{ EVTYPE_CN[t] || t }} <span class="n">{{ cnt[t] || 0 }}</span>
          </span>
          <span class="flex1"></span>
          <span class="chip count-chip">共 {{ filtered.length }} 条</span>
        </div>
        <div style="margin-top:10px">
        <div v-for="e in paged" :key="e.id" class="ev-row">
          <div class="ev-head">
            <span class="badge">{{ e.type }}</span>
            <span class="chip">阶段 {{ e.stage }}</span>
            <span class="chip" v-if="e.risk" :style="{color: e.risk === 'L0' ? 'var(--muted)' : 'var(--gold)'}">{{ e.risk }}</span>
            <span class="chip" v-if="e.approved_by" style="color:var(--accent2)">approved_by={{ e.approved_by }}</span>
            <span v-if="e.exit_code !== undefined && e.exit_code !== 0" class="chip" style="color:var(--red)">exit={{ e.exit_code }}</span>
            <span class="flex1"></span>
            <span style="color:var(--muted);font-size:11px">{{ fmtDateTime(e.created_at) }}<template v-if="e.duration_ms"> · {{ e.duration_ms }}ms</template></span>
          </div>
          <pre class="ev-body" v-if="e.input">{{ e.input }}</pre>
          <pre class="ev-body dim" v-if="e.output">{{ String(e.output).slice(0, 500) }}</pre>
        </div>
        <p v-if="!rows.length" style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无证据——阶段执行（命令/产出/审批）后在此可见，全部为真实执行留痕。</p>
        <AppPager v-model:page="page" :pages="pages" :total="filtered.length" />
        </div>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 §4）：证据中心——真实数据（projects.detail.evidence，v9.9.1
// 起 dispatch/Permit/引擎执行统一落证据链）。v10.1 统一列表模式：类型 pill + 每页 20 条。
import { ref, computed, onMounted } from 'vue'
import { projects } from '../stores/projects.js'
import { fmtDateTime, EVTYPE_CN } from '../labels.js'
import { usePager } from '../composables/usePager.js'
import AppPager from '../components/ui/AppPager.vue'

const loading = ref(false), flt = ref('all')
const rows = computed(() => projects.detail?.evidence || [])
const types = computed(() => [...new Set(rows.value.map(e => e.type).filter(Boolean))])
const cnt = computed(() => {
  const m = {}
  for (const e of rows.value) m[e.type] = (m[e.type] || 0) + 1
  return m
})
const filtered = computed(() => flt.value === 'all' ? rows.value : rows.value.filter(e => e.type === flt.value))
const { page, pages, paged } = usePager(filtered, 20)

async function refresh() {
  if (!projects.currentId) return
  loading.value = true
  try { await projects.select(projects.currentId) } finally { loading.value = false }
}
onMounted(refresh)
</script>

<style scoped>
.ev-row{border-top:1px solid var(--border);padding:8px 2px}
.ev-row:first-of-type{border-top:none}
.ev-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.ev-body{margin:6px 0 0;font-size:11.5px;background:var(--bg3);padding:8px;border-radius:6px;overflow:auto;white-space:pre-wrap;font-family:var(--mono, monospace);max-height:180px}
.ev-body.dim{color:var(--text2)}
</style>
