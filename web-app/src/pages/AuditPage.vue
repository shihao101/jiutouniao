<template>
  <div class="page">
    <div class="pagehead"><h2>审计中心</h2><span class="sub">Gateway 授权决策/状态变化追加记录（ALLOW/DENY/WAIT_APPROVAL，correlation 贯通）</span>
      <span class="flex1"></span>
      <span class="chip" v-if="rows.length">共 {{ rows.length }} 条</span>
      <button class="small" @click="load" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center">
          <span class="flt" :class="{on: flt==='all'}" @click="flt='all'">全部</span>
          <span class="flt" :class="{on: flt==='ALLOW'}" @click="flt='ALLOW'">放行 {{ cnt.allow }}</span>
          <span class="flt" :class="{on: flt==='DENY'}" @click="flt='DENY'">拒绝 {{ cnt.deny }}</span>
          <span class="flt" :class="{on: flt==='WAIT_APPROVAL'}" @click="flt='WAIT_APPROVAL'">待审批 {{ cnt.wait }}</span>
          <input v-model="q" placeholder="搜索动作/原因码/任务/关联ID…" style="flex:1;min-width:180px;max-width:320px">
        </div>
        <div v-if="err" style="color:var(--gold);font-size:12.5px;margin-bottom:8px">{{ err }}</div>
        <table v-if="filtered.length" class="grid">
          <thead>
            <tr><th>时间</th><th>决策</th><th>动作</th><th>原因码</th><th>引擎</th><th>任务</th><th>关联ID</th><th>Actor</th></tr>
          </thead>
          <tbody>
            <tr v-for="e in filtered" :key="e.id">
              <td style="font-size:11.5px;color:var(--text2);white-space:nowrap">{{ e.created_at }}</td>
              <td><span class="badge" :style="{color: decisionColor(e.decision)}">{{ e.decision }}</span></td>
              <td style="font-family:monospace;font-size:11.5px;max-width:280px;overflow-wrap:anywhere">{{ e.action || e.action_id || '—' }}</td>
              <td style="font-size:11.5px" :style="{color: e.decision === 'DENY' ? 'var(--gold)' : 'var(--muted)'}">{{ e.reason_code || '—' }}</td>
              <td>{{ e.engine_id || '—' }}</td>
              <td style="font-size:11.5px">{{ e.task_id || '—' }}</td>
              <td style="font-size:11px;color:var(--muted);font-family:monospace">{{ e.correlation_id || '—' }}</td>
              <td style="font-size:11.5px;color:var(--muted)">{{ e.actor || '—' }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无审计事件——引擎网关首次裁决（放行/拒绝/待审批）后在此可见，追加写入不可篡改。</p>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 UI-13）：审计中心页——只读直连 /api/projects/{id}/audit-events，
// 决策筛选 + 全文检索（动作/原因码/任务/关联ID）；30s 节流轮询。
import { ref, computed, onMounted, watch } from 'vue'
import { auditAPI } from '../api/client.js'
import { usePolling } from '../composables/usePolling.js'
import { projects } from '../stores/projects.js'

const rows = ref([]), loading = ref(false), err = ref(''), flt = ref('all'), q = ref('')

const cnt = computed(() => ({
  allow: rows.value.filter(e => e.decision === 'ALLOW').length,
  deny: rows.value.filter(e => e.decision === 'DENY').length,
  wait: rows.value.filter(e => e.decision === 'WAIT_APPROVAL').length,
}))
const filtered = computed(() => {
  let out = flt.value === 'all' ? rows.value : rows.value.filter(e => e.decision === flt.value)
  const kw = q.value.trim().toLowerCase()
  if (kw) out = out.filter(e =>
    [e.action, e.action_id, e.reason_code, e.task_id, e.engine_id, e.correlation_id, e.actor]
      .some(v => String(v || '').toLowerCase().includes(kw)))
  return out
})

function decisionColor(d) {
  return { ALLOW: 'var(--green)', DENY: 'var(--red)', WAIT_APPROVAL: 'var(--gold)' }[d] || 'var(--text2)'
}

async function load() {
  if (!projects.currentId) return
  loading.value = true; err.value = ''
  try { rows.value = (await auditAPI.list(projects.currentId)) || [] }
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
.flt{padding:2px 10px;border-radius:var(--r-full);background:var(--bg3);color:var(--text2);font-size:11.5px;cursor:pointer}
.flt.on{background:var(--grad-nav);color:var(--accent2)}
</style>
