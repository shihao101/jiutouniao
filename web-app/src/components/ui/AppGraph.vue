<template>
  <div class="app-graph" v-html="clean"></div>
</template>

<script setup>
// P0 基础组件：攻击路径图展示壳（v10.1——报告页/引擎中心共用；入参为 graphviz SVG 原文，渲染前统一过 sanitizeSvg）
import { computed } from 'vue'
import { sanitizeSvg } from '../../utils/sanitizeSvg.js'

const props = defineProps({ svg: { type: String, default: '' } })
const clean = computed(() => sanitizeSvg(props.svg))
</script>

<style scoped>
.app-graph{overflow:auto;margin-top:8px}
.app-graph :deep(svg){max-width:100%;height:auto}
</style>
