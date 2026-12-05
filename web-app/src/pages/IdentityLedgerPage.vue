<template>
  <div class="page">
    <div class="pagehead"><h2>身份台账</h2><span class="sub">v9.9.1 身份七态治理投影（ANONYMOUS/AUTHENTICATED/LOW_PRIVILEGE/HIGH_PRIVILEGE/SERVICE_IDENTITY × 有效/过期/失效/吊销）</span>
      <span class="flex1"></span>
      <button class="small" @click="load" :disabled="loading">{{ loading ? '加载中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div v-if="err" style="color:var(--gold);font-size:12.5px;margin-bottom:8px">{{ err }}</div>
        <div class="table-wrap"><table v-if="rows.length" class="grid">
          <thead>
            <tr><th>名称</th><th>状态</th><th>类型</th><th>角色</th><th>租户/目标</th><th>凭据引用</th><th>来源</th><th>获取时间</th><th>到期</th></tr>
          </thead>
          <tbody>
            <tr v-for="r in rows" :key="r.id">
              <td><b>{{ r.name }}</b><div style="color:var(--muted);font-size:11px" v-if="r.note">{{ r.note }}</div></td>
              <td><span class="badge" :style="{color: stateColor(r.state_label)}">{{ r.state_label }}</span></td>
              <td>{{ r.kind }}</td>
              <td>{{ r.role || '—' }}</td>
              <td>{{ r.tenant || r.target_ref || '—' }}</td>
              <td style="font-family:monospace;font-size:11.5px">{{ r.credential_ref || '—' }}</td>
              <td>{{ r.source || '—' }}<div style="color:var(--muted);font-size:11px" v-if="r.updated_by">{{ r.updated_by }}</div></td>
              <td style="font-size:11.5px;color:var(--text2)">{{ r.acquired_at }}</td>
              <td style="font-size:11.5px" :style="{color: r.expires_at ? 'var(--gold)' : 'var(--muted)'}">{{ r.expires_at || '不过期' }}</td>
            </tr>
          </tbody>
        </table></div>
        <p v-if="!rows.length" style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无身份记录——智能体获取凭据/登录成功后自动登记（credential_ref 仅存引用，不落明文）。</p>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 §4）：身份台账页——只读直连 /api/projects/{id}/identities
import { ref, onMounted, watch } from 'vue'
import { identityAPI } from '../api/client.js'
import { usePolling } from '../composables/usePolling.js'
import { projects } from '../stores/projects.js'

const rows = ref([]), loading = ref(false), err = ref('')

function stateColor(l) {
  if (/EXPIRED|INVALID|REVOKED/.test(l)) return 'var(--red)'
  if (/ANONYMOUS/.test(l)) return 'var(--muted)'
  if (/HIGH_PRIVILEGE|SERVICE/.test(l)) return 'var(--gold)'
  return 'var(--green)'
}

async function load() {
  if (!projects.currentId) return
  loading.value = true; err.value = ''
  try { rows.value = (await identityAPI.list(projects.currentId)) || [] }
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
