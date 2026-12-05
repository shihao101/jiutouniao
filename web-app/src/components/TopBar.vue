<template>
  <div class="topbar">
    <b style="color:var(--accent2);letter-spacing:1px">九头鸟（鬼車）</b>
    <span class="chip" title="实际运行版本">{{ session.pubinfo?.version ? 'v' + session.pubinfo.version : '' }}</span>

    <select style="max-width:260px" :value="projects.currentId" @change="onSelect($event.target.value)" title="切换项目">
      <option value="">— 选择项目 —</option>
      <option v-for="p in projects.list" :key="p.id" :value="p.id">{{ p.id }} · {{ p.name }}（{{ STATUS_CN[p.status] || p.status }}）</option>
    </select>

    <span v-if="projects.current" class="badge" :class="projects.current.status">{{ STATUS_CN[projects.current.status] || projects.current.status }}</span>

    <span style="flex:1"></span>

    <template v-if="projects.current">
      <span v-if="wsState" class="chip" :style="{color: stream.connected ? 'var(--green)' : 'var(--gold)'}">{{ wsState }}</span>

      <!-- v10.1：项目操作菜单——策略/熔断/删除收进下拉，危险操作不再常驻顶栏 -->
      <div class="menu-anchor">
        <button class="small" @click.stop="menuOpen = !menuOpen" aria-haspopup="menu" :aria-expanded="menuOpen">
          项目操作 <component :is="menuOpen ? ChevronUp : ChevronDown" :size="12" aria-hidden="true" />
        </button>
        <div v-if="menuOpen" class="dropdown" role="menu" @click.stop>
          <div class="dd-item" role="menuitem" @click="copyWs"><Copy :size="14" aria-hidden="true" />复制工作区路径</div>
          <div class="dd-divider"></div>
          <div class="dd-title">审批策略</div>
          <div v-for="p in POLICY_ITEMS" :key="p.v" class="dd-item" role="menuitemradio" :aria-checked="policyNow === p.v" @click="setPolicy(p.v)">
            {{ p.label }}<span v-if="policyNow === p.v" class="dd-check">✓</span>
          </div>
          <div class="dd-divider"></div>
          <div class="dd-item dd-danger" role="menuitem" :class="{ 'dd-disabled': !projects.isRunning }" @click="projects.isRunning && kill()">
            <Zap :size="14" aria-hidden="true" />熔断（紧急停止全部自主操作）
          </div>
          <div class="dd-item dd-danger" role="menuitem" :class="{ 'dd-disabled': projects.isRunning }" @click="!projects.isRunning && delProject()">
            <Trash2 :size="14" aria-hidden="true" />删除项目…
          </div>
        </div>
      </div>
    </template>

    <span v-if="tokenText" class="chip" :style="{color:'var(--purple)'}">{{ tokenText }}</span>

    <!-- v10.1：通知中心（待审批/高危发现/S8 报告）——审批中心页收编后的统一入口 -->
    <div class="bell-wrap" v-if="projects.current">
      <button class="small ghost tb-icon" @click.stop="bellOpen = !bellOpen" :aria-label="'通知，' + pendingCount + ' 条待审批'">
        <Bell :size="15" aria-hidden="true" />
        <span v-if="pendingCount" class="bdg">{{ pendingCount }}</span>
      </button>
      <div v-if="bellOpen" class="dropdown" @click.stop>
        <div class="dd-title">待办通知</div>
        <div v-for="a in projects.pendingApprovals" :key="a.id" class="dd-item" @click="goto('/workbench')">
          <span class="dd-dot dd-dot-warn" aria-hidden="true"></span><span>审批工单待批准 · 阶段 {{ a.stage }}</span>
        </div>
        <div v-if="!projects.pendingApprovals.length" class="dd-item dd-dim">○ 无待审批工单</div>
        <div class="dd-item" @click="goto('/findings')">
          <span class="dd-dot dd-dot-danger" aria-hidden="true"></span><span>高危发现 {{ highCount }} 条</span>
        </div>
        <div class="dd-item" @click="goto('/report')">
          <span class="dd-dot dd-dot-muted" aria-hidden="true"></span><span>S8 报告{{ reportReady ? '已生成' : '尚未生成' }}</span>
        </div>
      </div>
    </div>

    <button class="small ghost tb-icon" @click="session.toggleTheme()" :title="session.theme === 'dark' ? '切换浅色主题' : '切换深色主题'" :aria-label="session.theme === 'dark' ? '切换浅色主题' : '切换深色主题'">
      <component :is="session.theme === 'dark' ? Moon : Sun" :size="14" aria-hidden="true" /><span class="tb-txt">{{ session.theme === 'dark' ? '深色' : '浅色' }}</span>
    </button>
    <span class="chip"><UserRound :size="12" style="vertical-align:-2px" aria-hidden="true" /> {{ session.user }}</span>
    <button class="small ghost" @click="logout"><LogOut :size="13" style="vertical-align:-2px" aria-hidden="true" /> 退出</button>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Bell, Moon, Sun, LogOut, UserRound, ChevronDown, ChevronUp, Zap, Trash2, Copy } from 'lucide-vue-next'
import { session } from '../stores/session.js'
import { projects } from '../stores/projects.js'
import { stream } from '../stores/stream.js'
import { STATUS_CN, sevBase } from '../labels.js'
import { api } from '../api.js'

const router = useRouter()

// 版本号加载兜底：App.vue 仅在「带会话刷新」时拉取 pubinfo，
// 登录页进入时从不加载，导致顶栏版本 chip 恒为空（Bug#1 表现①）
onMounted(async () => {
  if (!session.pubinfo) {
    // v10.0.2（UI-03）：pubinfo 迁移统一 client
    session.pubinfo = await import('../api/client.js').then(m => m.api('/api/public/info')).catch(() => null)
  }
})
const wsState = computed(() => {
  if (!projects.currentId) return ''
  const u = projects.detail?.usage
  const tok = u?.total_tokens ? `${u.total_tokens.toLocaleString()} tok · $${projects.cost()}` : ''
  return (stream.connected ? '● ' : '● 断连 ') + (tok || '实时')
})
const tokenText = computed(() => {
  const u = projects.detail?.usage
  return u?.total_tokens ? null : ''
})

// v10.1 通知中心：待审批数红点 + 三类待办下拉（点外部/Esc 关闭，点击项跳转并收起）
const bellOpen = ref(false)
// v10.1 项目操作菜单：策略/熔断/删除收进下拉
const menuOpen = ref(false)
const POLICY_ITEMS = [
  { v: 'engine', label: '引擎裁决档（L1 自动/L2 语义裁决）' },
  { v: 'l1', label: '仅 L1 自动' },
  { v: 'all', label: '全部自动' },
  { v: 'manual', label: '全部人工' },
]
const policyNow = computed(() => projects.current?.auto_approve || 'engine')
const pendingCount = computed(() => projects.pendingApprovals.length)
const highCount = computed(() => (projects.detail?.findings || []).filter(f => sevBase(f.severity) === '高').length)
const reportReady = computed(() => {
  // report.md 存在性以 detail 交付物投影为准（避免额外请求；未加载时按未生成口径）
  const files = projects.files || []
  return files.length > 0 && files.some(f => f.path === 'report.md')
})
function goto(path) { bellOpen.value = false; router.push(path) }
function onDocClick(e) {
  if (!e.target.closest('.bell-wrap')) bellOpen.value = false
  if (!e.target.closest('.menu-anchor')) menuOpen.value = false
}
function onEsc(e) { if (e.key === 'Escape') { bellOpen.value = false; menuOpen.value = false } }
onMounted(() => { document.addEventListener('click', onDocClick); document.addEventListener('keydown', onEsc) })
onUnmounted(() => { document.removeEventListener('click', onDocClick); document.removeEventListener('keydown', onEsc) })

async function onSelect(id) {
  if (!id) return router.push('/')
  await projects.select(id)
  router.push('/workbench')
}
async function kill() {
  // v8.3.5（用户实报）：prompt() 取消返回 null 与空串确认必须区分——
  // 原 `prompt() || '人工熔断'` 把取消兜底为默认原因，取消等于确认（熔断误触发）
  const input = prompt('熔断原因：')
  if (input === null) return // 用户点击取消——不熔断
  const reason = input.trim() || '人工熔断'
  try {
    await api(`/api/projects/${projects.currentId}/kill`, 'POST', { reason })
    session.showToast('已一键熔断')
    await projects.refresh()
  } catch (e) { session.showToast(e.message) }
}
// v8.3.1 P3：审批策略切换（POST policy——引擎联动放行存量待批工单，见 handlePolicy）
// BUG-V101-014 修复（v10.1.0 全流程验证，用户实报）：载荷键名必须为 auto_approve——
// v10.1.0 顶栏重构（012bb68）把策略切换收进「项目操作」菜单时误写为 { policy }，
// 后端 handlePolicy 解析 auto_approve 收到空串 → 四档全部 400（菜单功能 100% 失效）。
async function setPolicy(policy) {
  if (!projects.currentId) return
  try {
    await api(`/api/projects/${projects.currentId}/policy`, 'POST', { auto_approve: policy })
    await projects.refresh()
  } catch (e) { alert(e.message || '策略切换失败') }
}
// v5.3.5：彻底删除项目（记录+工作区）——两步确认，运行中禁用（后端同样拒绝）
async function delProject() {
  const id = projects.currentId
  if (!id) return
  if (!confirm(`彻底删除项目 ${id}？\n\n将同时删除全部记录（发现/证据/时间线/覆盖/子任务/用量等）与工作区目录（deliverables/evidence/报告）。\n此操作不可恢复！`)) return
  const typed = prompt(`二次确认：请输入项目编号 ${id} 以执行删除`)
  if (typed !== id) { session.showToast('编号不一致，已取消删除'); return }
  try {
    await api(`/api/projects/${id}`, 'DELETE')
    session.showToast('项目已彻底删除')
    await projects.loadList()
    await projects.select('')
    router.push('/')
  } catch (e) { session.showToast(e.message) }
}
// v2.7.1：一键复制工作区路径——导入 APP/小程序包时按编号找到宿主机 projects/<编号>/ 目录
async function copyWs() {
  const t = `projects/${projects.current.id}`
  try { await navigator.clipboard.writeText(t) } catch {
    const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select()
    document.execCommand('copy'); ta.remove()
  }
  session.showToast('已复制：' + t + '（放入 APP/小程序包后，智能体下一轮自动可见）')
}
async function logout() {
  try { await api('/api/logout', 'POST') } catch (e) {}
  session.logout(); location.hash = '#/login'; location.reload()
}
</script>

<style scoped>
.topbar{height:46px;display:flex;align-items:center;gap:10px;padding:0 14px;border-bottom:1px solid var(--border);background:var(--bg2)}
.tb-icon{display:inline-flex;align-items:center;gap:4px}
.tb-txt{font-size:var(--fs-xs)}
/* v10.1 通知中心/项目操作 下拉 */
.bell-wrap,.menu-anchor{position:relative}
.bdg{position:absolute;top:-4px;right:-5px;min-width:16px;height:16px;padding:0 4px;border-radius:8px;
  background:var(--red);color:#fff;font-size:10px;line-height:16px;text-align:center;font-weight:700}
.dropdown{position:absolute;top:calc(100% + 6px);right:0;min-width:250px;background:var(--bg3);
  border:1px solid var(--border-strong);border-radius:var(--r-md);box-shadow:var(--shadow-lg);padding:6px;z-index:60}
.dd-title{font-size:var(--fs-xs);color:var(--muted);font-weight:700;letter-spacing:.08em;padding:6px 10px 4px}
.dd-item{display:flex;align-items:center;gap:9px;padding:8px 10px;border-radius:var(--r-sm);
  font-size:var(--fs-sm);color:var(--text);cursor:pointer}
.dd-item:hover{background:var(--brand-tint)}
.dd-dim{color:var(--muted);cursor:default}
.dd-dim:hover{background:transparent}
.dd-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.dd-dot-warn{background:var(--gold)}
.dd-dot-danger{background:var(--red)}
.dd-dot-muted{background:var(--muted)}
.dd-divider{height:1px;background:var(--border);margin:5px 4px}
.dd-check{margin-left:auto;color:var(--accent2);font-weight:700}
.dd-danger{color:var(--red)}
.dd-danger:hover{background:var(--danger-tint)}
.dd-disabled{opacity:.45;pointer-events:none}
</style>