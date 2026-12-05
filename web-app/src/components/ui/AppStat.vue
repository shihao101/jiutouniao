<template>
  <div class="app-stat stat-grad" :class="{ 'stat-energy': tone === 'energy' }" :style="{ '--tone': toneColor }">
    <span class="k-ic" :class="'k-ic-' + tone"><component :is="icon" v-if="icon" :size="15" aria-hidden="true" /></span>
    <div class="app-stat-v stat-num" :style="{ color: toneColor }">{{ value }}</div>
    <div class="app-stat-l">{{ label }}</div>
    <div v-if="meta" class="app-stat-m">{{ meta }}</div>
  </div>
</template>

<script setup>
// P0 基础组件：统计卡（v10.1 企业风 KPI 结构——角标图标 + 等宽数字 + 标签 + meta 次行）
import { computed } from 'vue'
const props = defineProps({
  value: { type: [String, Number], required: true },
  label: { type: String, required: true },
  tone: { type: String, default: 'info' }, // ok/danger/warn/info/block/neutral/energy
  icon: { type: [Object, Function], default: null },
  meta: { type: String, default: '' },
})
const TONES = { ok: 'var(--state-ok)', danger: 'var(--state-danger)', warn: 'var(--state-run)', info: 'var(--state-info)', block: 'var(--state-block)', neutral: 'var(--text)', energy: 'var(--energy)' }
const toneColor = computed(() => TONES[props.tone] || TONES.info)
</script>

<style scoped>
.app-stat{position:relative;background:var(--bg2);border:1px solid var(--border);border-radius:var(--r-md);
  padding:16px 18px;box-shadow:var(--shadow-sm);display:flex;flex-direction:column;gap:3px;min-height:92px;
  transition:transform var(--tr-fast),box-shadow var(--tr),border-color var(--tr)}
.app-stat.stat-energy{border-color:var(--gold);
  background:linear-gradient(160deg,var(--warn-tint),var(--bg2) 58%);
  box-shadow:0 0 0 1px rgba(201,149,50,.18), var(--shadow-sm)}
html[data-theme='light'] .app-stat.stat-energy{border-color:var(--gold)}
.app-stat:hover{transform:translateY(-1px);box-shadow:var(--shadow-md);border-color:var(--border-strong)}
.k-ic{position:absolute;top:14px;right:14px;width:30px;height:30px;border-radius:8px;
  display:grid;place-items:center;background:var(--brand-tint);color:var(--brand)}
.k-ic-warn{background:var(--warn-tint);color:var(--warn)}
.k-ic-danger{background:var(--danger-tint);color:var(--danger)}
.k-ic-ok{background:var(--ok-tint);color:var(--ok)}
.k-ic-block{background:var(--purple-tint);color:var(--purple)}
.k-ic-neutral{background:var(--bg3);color:var(--muted)}
.app-stat-v{display:flex;align-items:center;font-size:var(--fs-num);font-weight:700;line-height:1.2}
.app-stat-l{font-size:var(--fs-xs);color:var(--muted)}
.app-stat-m{font-size:var(--fs-xs);color:var(--text2)}
</style>
