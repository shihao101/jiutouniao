<template>
  <div class="page">
      <div class="pagehead"><h2>资产台账</h2><span class="sub">全部已登记资产 · 类型/值/详情/阶段</span></div>
    <div v-if="!projects.current" class="empty">选择项目后显示资产</div>
    <template v-else-if="!projects.detail">
      <div class="skeleton" style="height:36px;margin-bottom:8px"></div>
      <div v-for="i in 8" :key="i" class="skeleton" style="height:34px;margin-bottom:6px"></div>
    </template>
    <div v-else class="table-wrap">
    <table>
      <thead><tr><th scope="col">类型</th><th scope="col">资产值</th><th scope="col">详情</th><th scope="col">阶段</th></tr></thead>
      <tbody>
        <tr v-if="!(projects.detail?.assets || []).length"><td colspan="4" class="empty">暂无资产</td></tr>
        <tr v-for="a in paged" :key="a.id">
          <td>{{ a.type }}</td>
          <td class="mono">{{ a.value }}</td>
          <td style="color:var(--text2);word-break:break-all">{{ a.detail }}</td>
          <td>{{ a.stage }}</td>
        </tr>
      </tbody>
    </table>
    </div>
    <AppPager v-model:page="page" :pages="pages" :total="rows.length" />
  </div>
</template>

<script setup>
import { computed, onMounted } from 'vue'
import { usePager } from '../composables/usePager.js'
import AppPager from '../components/ui/AppPager.vue'
import { projects } from '../stores/projects.js'
onMounted(() => { if (projects.currentId && !projects.detail) projects.select(projects.currentId) })
// v8.4.1 I1：分页逻辑统一（usePager 组合式）
const rows = computed(() => projects.detail?.assets || [])
const { page, pages, paged } = usePager(rows, 50)
</script>
