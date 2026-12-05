<template>
  <div class="page">
    <div class="pagehead"><h2>资产台账</h2><span class="sub">全部已登记资产 · 类型/值/详情/阶段</span>
      <span class="flex1"></span>
      <button class="small" @click="exportCsv">导出 CSV</button>
    </div>
    <div v-if="!projects.current" class="empty">选择项目后显示资产</div>
    <template v-else-if="!projects.detail">
      <div class="skeleton" style="height:36px;margin-bottom:8px"></div>
      <div v-for="i in 8" :key="i" class="skeleton" style="height:34px;margin-bottom:6px"></div>
    </template>
    <template v-else>
    <!-- v10.1 统一列表模式：搜索 + 类型筛选 pill + 总数 + 每页 20 条 -->
    <div class="toolbar">
      <input v-model="q" type="search" placeholder="搜索资产值/详情…" style="width:240px">
      <span class="chip count-chip">{{ filtered.length }} 条</span>
      <span class="flex1"></span>
      <span v-for="t in types" :key="t" class="type-pill" :class="{ on: typeF === t }" @click="typeF = typeF === t ? '' : t">
        {{ t }} <span class="n">{{ typeCount[t] || 0 }}</span>
      </span>
    </div>
    <div class="card" style="padding:0">
      <div class="table-wrap">
        <table>
          <thead><tr><th scope="col">类型</th><th scope="col">资产值</th><th scope="col">详情</th><th scope="col">阶段</th></tr></thead>
          <tbody>
            <tr v-if="!filtered.length"><td colspan="4" class="empty">无匹配资产{{ rows.length ? '——调整搜索或筛选条件' : '' }}</td></tr>
            <tr v-for="a in paged" :key="a.id">
              <td><span class="chip">{{ a.type }}</span></td>
              <td class="mono">{{ a.value }}</td>
              <td style="color:var(--text2);word-break:break-all">{{ a.detail }}</td>
              <td>{{ a.stage }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <AppPager v-model:page="page" :pages="pages" :total="filtered.length" />
    </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { usePager } from '../composables/usePager.js'
import AppPager from '../components/ui/AppPager.vue'
import { projects } from '../stores/projects.js'
onMounted(() => { if (projects.currentId && !projects.detail) projects.select(projects.currentId) })
const rows = computed(() => projects.detail?.assets || [])
// v10.1 统一列表模式：搜索/类型筛选 + 每页 20 条
const q = ref(''), typeF = ref('')
const types = computed(() => [...new Set(rows.value.map(a => a.type).filter(Boolean))])
const typeCount = computed(() => { const m = {}; for (const a of rows.value) m[a.type] = (m[a.type] || 0) + 1; return m })
const filtered = computed(() => {
  let out = typeF.value ? rows.value.filter(a => a.type === typeF.value) : rows.value
  const kw = q.value.trim().toLowerCase()
  if (kw) out = out.filter(a => (a.value || '').toLowerCase().includes(kw) || (a.detail || '').toLowerCase().includes(kw))
  return out
})
const { page, pages, paged } = usePager(filtered, 20)
function exportCsv() {
  const head = '类型,资产值,详情,阶段\n'
  const body = rows.value.map(a => [a.type, a.value, (a.detail || '').replace(/"/g, '""'), a.stage].map(v => `"${String(v ?? '')}"`).join(',')).join('\n')
  const blob = new Blob(['\ufeff' + head + body], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a'); a.href = url; a.download = `assets_${projects.currentId}.csv`; a.click()
  URL.revokeObjectURL(url)
}
</script>
