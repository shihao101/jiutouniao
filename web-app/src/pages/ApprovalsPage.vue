<template>
  <div class="page">
    <div class="pagehead"><h2>授权审批中心</h2><span class="sub">PEP 审批工单：批准即签发 ExecutionPermit（5 分钟短时效·单次消费），批准后由执行器凭据放行</span>
      <span class="flex1"></span>
      <button class="small" @click="refresh" :disabled="loading">{{ loading ? '刷新中…' : '刷新' }}</button>
    </div>
    <div v-if="!projects.currentId" class="card" style="color:var(--muted)">请先在顶栏选择项目。</div>
    <template v-else>
      <div class="card">
        <div class="sec-title" style="color:var(--gold)">◆ 待审批（{{ pending.length }}）</div>
        <div v-if="!pending.length" style="color:var(--muted);font-size:12.5px;margin:4px 0 10px">无待审批工单</div>
        <div v-for="a in pending" :key="a.id" class="ap-row">
          <div class="ap-meta"><span class="badge" :style="{color: riskColor(a.risk)}">{{ a.risk }}</span> 阶段 {{ a.stage }} · {{ fmtDateTime(a.requested_at) }} 发起
            <span v-if="a.expires_at" class="chip" style="color:var(--gold)">有效期至 {{ a.expires_at }}</span>
          </div>
          <pre class="ap-action">{{ a.action }}</pre>
          <div class="ap-meta" style="margin-top:5px;font-size:11px;color:var(--muted)">
            <span v-if="a.action_digest">摘要 <span style="font-family:monospace">{{ a.action_digest }}</span></span>
            <span v-if="a.auth_version">授权版本 {{ a.auth_version }}</span>
          </div>
          <div style="display:flex;gap:8px;margin-top:6px">
            <button class="small primary" :disabled="busy === a.id" @click="decide(a.id, true)">批准</button>
            <button class="small danger" :disabled="busy === a.id" @click="decide(a.id, false)">拒绝</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="sec-title">Permit 状态（{{ permits.length }}）<span style="font-weight:400;font-size:11.5px;color:var(--muted)">批准即签发 pm- 凭据 · 5 分钟短时效 · 单次消费</span></div>
        <table v-if="permits.length" class="grid">
          <thead><tr><th>PermitID</th><th>状态</th><th>风险</th><th>阶段</th><th>动作摘要</th><th>消费</th><th>签发</th><th>到期</th></tr></thead>
          <tbody>
            <tr v-for="p in permits" :key="p.permit_id">
              <td style="font-family:monospace;font-size:11.5px">{{ p.permit_id }}</td>
              <td><span class="badge" :style="{color: permitColor(p)}">{{ permitCN(p) }}</span></td>
              <td>{{ p.risk || '—' }}</td>
              <td>{{ p.stage }}</td>
              <td style="font-family:monospace;font-size:11px">{{ p.action_digest }}</td>
              <td>{{ p.consumed_count }}/{{ Math.max(p.max_executions || 0, 1) }}</td>
              <td style="font-size:11.5px;color:var(--text2)">{{ p.issued_at }}</td>
              <td style="font-size:11.5px" :style="{color: p.status === 'active' && expiredSoon(p) ? 'var(--gold)' : 'var(--muted)'}">{{ p.expires_at }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无 Permit——批准工单后由服务端签发；Permit 不等于动作已执行。</p>
      </div>

      <div class="card">
        <div class="sec-title">
          决策留痕（{{ history.length }} 条）
          <span class="flt" :class="{on: flt==='all'}" @click="flt='all'">全部</span>
          <span class="flt" :class="{on: flt==='approved'}" @click="flt='approved'">批准 {{ cnt.approved }}</span>
          <span class="flt" :class="{on: flt==='rejected'}" @click="flt='rejected'">拒绝 {{ cnt.rejected }}</span>
          <span class="flt" :class="{on: flt==='engine'}" @click="flt='engine'">引擎裁决 {{ cnt.engine }}</span>
        </div>
        <div v-for="a in history" :key="a.id" class="ap-row done">
          <div class="ap-meta">
            <span class="badge" :style="{color: riskColor(a.risk)}">{{ a.risk }}</span>
            <b>{{ statusCN(a.status) }}</b>
            <span :style="{color: decColor(a)}">{{ decType(a) }}</span>
            <span style="color:var(--muted)" :title="a.decided_by">{{ a.decided_by }} · {{ fmtDateTime(a.decided_at) }}</span>
          </div>
          <pre class="ap-action dim">{{ (a.action || '').slice(0, 160) }}</pre>
        </div>
        <p v-if="!history.length" style="color:var(--muted);font-size:12.5px;margin:4px 0">暂无决策留痕——首个审批工单裁决后在此可见。</p>
      </div>
    </template>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 UI-06）：授权审批中心——真实工单数据（projects.detail.approvals）
// + POST /api/approvals/{id}/decide + Permit 状态（GET /permits 只读投影）；
// 批准即签发 Permit 的语义由后端保证，本页只发起决策，不自行生成授权结果。
import { ref, computed, onMounted } from 'vue'
import { projects } from '../stores/projects.js'
import { api, permitAPI } from '../api/client.js'
import { fmtDateTime } from '../labels.js'
import { session } from '../stores/session.js'

const loading = ref(false), busy = ref(''), flt = ref('all')
const approvals = computed(() => projects.detail?.approvals || [])
const pending = computed(() => approvals.value.filter(a => a.status === 'pending'))
const permits = ref([])
const history = computed(() => {
  const done = approvals.value.filter(a => a.status !== 'pending')
  if (flt.value === 'all') return done
  if (flt.value === 'engine') return done.filter(a => String(a.decided_by || '').startsWith('engine-adjudicator'))
  if (flt.value === 'rejected') return done.filter(a => a.status === 'rejected')
  return done.filter(a => a.status === 'approved' && !String(a.decided_by || '').startsWith('engine-adjudicator'))
})
const cnt = computed(() => {
  const done = approvals.value.filter(a => a.status !== 'pending')
  return {
    approved: done.filter(a => a.status === 'approved').length,
    rejected: done.filter(a => a.status === 'rejected').length,
    engine: done.filter(a => String(a.decided_by || '').startsWith('engine-adjudicator')).length,
  }
})

function riskColor(r) {
  return { L3: 'var(--red)', L2: 'var(--gold)' }[r] || 'var(--muted)'
}
function statusCN(s) {
  return { approved: '已批准', rejected: '已拒绝', 'auto-approved': '自动批准' }[s] || s
}
function decType(a) {
  return String(a.decided_by || '').startsWith('engine-adjudicator') ? '引擎自动裁决' : (a.decided_by || '人工')
}
function decColor(a) {
  return a.status === 'rejected' ? 'var(--red)' : 'var(--green)'
}
function permitColor(p) {
  return { active: 'var(--green)', consumed: 'var(--accent2)', expired: 'var(--gold)', revoked: 'var(--red)' }[p.status] || 'var(--text2)'
}
function permitCN(p) {
  return { active: '可执行', consumed: '已消费', expired: '已过期', revoked: '已撤销' }[p.status] || p.status
}
function expiredSoon(p) {
  const t = new Date(String(p.expires_at).replace(' ', 'T'))
  return !isNaN(t) && t - Date.now() < 60 * 1000
}

async function refresh() {
  if (!projects.currentId) return
  loading.value = true
  try {
    await projects.select(projects.currentId)
    permits.value = (await permitAPI.list(projects.currentId)) || []
  } catch (e) {
    permits.value = []
    session.showToast(e.message || 'Permit 加载失败')
  } finally { loading.value = false }
}
async function decide(id, approve) {
  busy.value = id
  try {
    await api(`/api/approvals/${id}/decide`, 'POST', { approve })
    session.showToast(approve ? '已批准——Permit 已签发' : '已拒绝')
    await refresh()
  } catch (e) {
    session.showToast(e.message || '决策失败')
  } finally { busy.value = '' }
}
onMounted(refresh)
</script>

<style scoped>
.ap-row{border:1px solid var(--border);border-radius:var(--r-md);padding:10px 12px;margin-bottom:8px}
.ap-row.done{opacity:.82}
.ap-meta{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text2);flex-wrap:wrap}
.ap-action{margin:6px 0 0;font-size:11.5px;background:var(--bg3);padding:8px;border-radius:6px;overflow:auto;white-space:pre-wrap;font-family:var(--mono, monospace)}
.ap-action.dim{color:var(--text2);max-height:56px}
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.flt{padding:2px 10px;border-radius:var(--r-full);background:var(--bg3);color:var(--text2);font-size:11.5px;cursor:pointer}
.flt.on{background:var(--grad-nav);color:var(--accent2)}
.sec-title{display:flex;align-items:center;gap:8px;font-weight:600;font-size:13px;margin-bottom:8px}
</style>
