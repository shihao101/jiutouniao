<template>
  <nav class="nav" :class="{ min: navMin }" aria-label="主导航">
    <template v-for="item in items" :key="item.path || item.group">
      <div v-if="item.group" class="nav-group">{{ item.group }}</div>
      <div v-else class="nav-item" :class="{ on: $route.path === item.path }"
           :title="item.label" role="link" :aria-label="item.label" tabindex="0"
           @click="$router.push(item.path)" @keydown.enter="$router.push(item.path)">
        <component :is="item.icon" :size="17" stroke-width="1.7" class="ic" aria-hidden="true" />
        <span class="nav-label">{{ item.label }}</span>
        <span v-if="item.badge && item.badge()" class="nav-badge" aria-label="待处理">{{ item.badge() }}</span>
      </div>
    </template>
    <div class="nav-foot">
      <button class="ghost collapse-btn" :title="navMin ? '展开导航' : '收起导航'"
              :aria-label="navMin ? '展开导航' : '收起导航'" @click="navMin = !navMin">
        <component :is="navMin ? ChevronRight : PanelLeft" :size="15" aria-hidden="true" />
        <span v-if="!navMin" class="nav-label collapse-txt">收起</span>
      </button>
    </div>
  </nav>
</template>

<script setup>
// v10.1 企业风：四层分组（项目/成果/治理/知识系统）+ 可折叠 60px 图标态 + 待审批徽标
// （/approvals 独立页收编至工作台审批面板，导航项随 v10.1 移除）
import { ref } from 'vue'
import { LayoutDashboard, TerminalSquare, PlusCircle, Bug, Boxes, MonitorSmartphone, Clock3, Grid3x3, ScrollText, FileText, Settings2, History, Network, ShieldCheck, FileCheck2, IdCard, ScanEye, Container, Cpu, PanelLeft, ChevronRight } from 'lucide-vue-next'
import { useI18n } from 'vue-i18n'
import { projects } from '../stores/projects.js'

const { t } = useI18n()
const navMin = ref(false)
const items = [
  { group: '项目' },
  { path: '/', icon: LayoutDashboard, label: t('nav.dashboard') },
  { path: '/workbench', icon: TerminalSquare, label: t('nav.workbench'), badge: () => projects.pendingApprovals.length },
  { path: '/create', icon: PlusCircle, label: t('nav.create') },
  { group: '成果' },
  { path: '/findings', icon: Bug, label: t('nav.findings') },
  { path: '/assets', icon: Boxes, label: t('nav.assets') },
  { path: '/evidence', icon: FileCheck2, label: t('nav.evidence') },
  { path: '/timeline', icon: Clock3, label: t('nav.timeline') },
  { path: '/report', icon: FileText, label: t('nav.report') },
  { group: '治理' },
  { path: '/tasks', icon: Network, label: t('nav.tasks') },
  { path: '/engines', icon: Cpu, label: t('nav.engines') },
  { path: '/rt-cards', icon: ShieldCheck, label: t('nav.rtcards') },
  { path: '/identities', icon: IdCard, label: t('nav.identities') },
  { path: '/audit', icon: ScanEye, label: t('nav.audit') },
  { path: '/sandbox', icon: Container, label: t('nav.sandbox') },
  { path: '/devices', icon: MonitorSmartphone, label: t('nav.devices') },
  { group: '知识 · 系统' },
  { path: '/skills', icon: Grid3x3, label: t('nav.skills') },
  { path: '/heads', icon: ScrollText, label: t('nav.heads') },
  { path: '/settings', icon: Settings2, label: t('nav.settings') },
  { path: '/changelog', icon: History, label: t('nav.changelog') }
]
</script>

<style scoped>
.nav{width:224px;flex-shrink:0;background:var(--bg2);border-right:1px solid var(--border);
  display:flex;flex-direction:column;padding:10px 8px;gap:1px;overflow-y:auto;overflow-x:hidden;transition:width var(--tr)}
.nav.min{width:60px}
.nav-item{display:flex;align-items:center;gap:10px;height:34px;padding:0 10px;border-radius:var(--r-sm);
  color:var(--text2);font-size:var(--fs-sm);cursor:pointer;position:relative;white-space:nowrap;
  transition:background var(--tr-fast),color var(--tr-fast)}
.nav-item .ic{flex-shrink:0;color:var(--muted);transition:color var(--tr-fast)}
.nav-item:hover{background:var(--bg3);color:var(--text)}
.nav-item:hover .ic{color:var(--text2)}
.nav-item.on{background:var(--brand-tint);color:var(--brand-strong);font-weight:600}
.nav-item.on .ic{color:var(--brand-strong)}
.nav-item.on::before{content:"";position:absolute;left:-8px;top:6px;bottom:6px;width:3px;border-radius:2px;background:var(--accent2)}
.nav-badge{margin-left:auto;min-width:17px;height:16px;padding:0 5px;border-radius:8px;background:var(--red);
  color:#fff;font-size:10px;line-height:16px;text-align:center;font-weight:700}
.nav-group{font-size:10.5px;font-weight:700;letter-spacing:.14em;color:var(--muted);
  padding:14px 12px 5px;text-transform:uppercase}
.nav.min .nav-label,.nav.min .nav-group{display:none}
.nav.min .nav-item{justify-content:center;padding:0}
.nav-item:focus-visible{outline:2px solid var(--accent2);outline-offset:-2px}
.nav-foot{margin-top:auto;padding:10px 6px 4px;border-top:1px solid var(--border)}
.collapse-btn{width:100%;color:var(--muted)}
.collapse-txt{margin-left:8px;font-size:12px}
</style>
