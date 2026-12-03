<template>
  <nav class="rail" aria-label="主导航">
    <template v-for="item in items" :key="item.path || item.group">
      <div v-if="item.group" class="rail-group">{{ item.group }}</div>
      <div v-else class="rail-item" :class="{active: $route.path === item.path}"
           :title="item.label" role="link" :aria-label="item.label" tabindex="0"
           @click="$router.push(item.path)" @keydown.enter="$router.push(item.path)">
        <component :is="item.icon" :size="18" stroke-width="1.8" class="ic" aria-hidden="true" />
        <span class="lb">{{ item.label }}</span>
      </div>
    </template>
  </nav>
</template>

<script setup>
// P0 图标化：lucide 真图标替换文本符号（tree-shakable，仅打包引用项）
import { LayoutDashboard, TerminalSquare, PlusCircle, Bug, Boxes, MonitorSmartphone, Clock3, Grid3x3, ScrollText, FileText, Settings2, History, Network, ShieldCheck, ClipboardCheck, FileCheck2, IdCard, ScanEye, Container, Cpu } from 'lucide-vue-next'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
// v10.0.0（方案 01-WEB-UI-V1.0 §3）：四组分层（作业/治理/知识/系统）——
// 任务/引擎/审批入作业组；红队卡/身份台账/审计/证据/沙箱入治理组
const items = [
  { group: '作业' },
  { path: '/', icon: LayoutDashboard, label: t('nav.dashboard') },
  { path: '/workbench', icon: TerminalSquare, label: t('nav.workbench') },
  { path: '/create', icon: PlusCircle, label: t('nav.create') },
  { path: '/tasks', icon: Network, label: t('nav.tasks') },
  { path: '/engines', icon: Cpu, label: t('nav.engines') },
  { path: '/approvals', icon: ClipboardCheck, label: t('nav.approvals') },
  { path: '/findings', icon: Bug, label: t('nav.findings') },
  { path: '/assets', icon: Boxes, label: t('nav.assets') },
  { path: '/devices', icon: MonitorSmartphone, label: t('nav.devices') },
  { path: '/timeline', icon: Clock3, label: t('nav.timeline') },
  { path: '/report', icon: FileText, label: t('nav.report') },
  { group: '治理' },
  { path: '/rt-cards', icon: ShieldCheck, label: t('nav.rtcards') },
  { path: '/identities', icon: IdCard, label: t('nav.identities') },
  { path: '/audit', icon: ScanEye, label: t('nav.audit') },
  { path: '/evidence', icon: FileCheck2, label: t('nav.evidence') },
  { path: '/sandbox', icon: Container, label: t('nav.sandbox') },
  { group: '知识' },
  { path: '/skills', icon: Grid3x3, label: t('nav.skills') },
  { path: '/heads', icon: ScrollText, label: t('nav.heads') },
  { group: '系统' },
  { path: '/settings', icon: Settings2, label: t('nav.settings') },
  { path: '/changelog', icon: History, label: t('nav.changelog') }
]
</script>

<style scoped>
.rail{width:76px;border-right:1px solid var(--border);background:var(--bg2);display:flex;flex-direction:column;padding:8px 6px;gap:2px;overflow-y:auto}
.rail-item{display:flex;flex-direction:column;align-items:center;gap:4px;padding:9px 2px;border-radius:var(--r-sm);cursor:pointer;color:var(--text2);font-size:11px;transition:background var(--tr-fast),color var(--tr-fast)}
.rail-item:hover{background:var(--bg3);color:var(--text)}
.rail-item:focus-visible{outline:2px solid var(--accent2);outline-offset:-2px}
.rail-item.active{background:var(--grad-nav);color:var(--accent2);box-shadow:inset 0 0 0 1px rgba(88,166,255,.28)}
.rail-item .ic{line-height:1}
.rail-item.active .ic{filter:drop-shadow(0 0 6px rgba(88,166,255,.45))}
.rail-group{padding:10px 10px 4px;font-size:10px;color:var(--muted);letter-spacing:1px;border-top:1px solid var(--border);margin-top:8px}
.rail-group:first-child{border-top:none;margin-top:0}
</style>
