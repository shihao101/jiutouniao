<template>
  <div class="page">
      <div class="pagehead"><h2>专家头</h2><span class="sub">阶段/专项/主控提示词 · 点击查看</span></div>
    <!-- v10.1：分组筛选 -->
    <div class="toolbar">
      <span v-for="c in cats" :key="c.k" class="type-pill" :class="{ on: cat === c.k }" @click="cat = c.k">
        {{ c.l }} <span class="n">{{ c.k === 'all' ? heads.length : heads.filter(h => h.kind === c.k).length }}</span>
      </span>
    </div>
    <div class="grid2">
      <div v-for="h in filtered" :key="h.id" class="card skill" @click="session.showModal('提示词 · ' + h.id + ' · ' + h.name, h.body)">
        <b class="mono">{{ h.id }}</b> · {{ h.name }}
        <span class="badge pending" style="margin-left:8px">{{ h.kind === 'stage' ? '阶段 ' + String(h.stage || '').replace(/"/g, '') : h.kind === 'spec' ? '专项' : '主控' }}</span>
        <div style="color:var(--muted);font-size:11.5px;margin-top:6px">提示词 {{ (h.body || '').length }} 字 · 点击查看</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../api.js'
import { session } from '../stores/session.js'

const heads = ref([])
onMounted(async () => { heads.value = ((await api('/api/heads')) || []).sort((a, b) => (a.order || 99) - (b.order || 99)) })
// v10.1：分组筛选（全部/阶段/专项/主控）
const cat = ref('all')
const cats = [{ k: 'all', l: '全部' }, { k: 'stage', l: '阶段' }, { k: 'spec', l: '专项' }, { k: 'main', l: '主控' }]
const filtered = computed(() => cat.value === 'all' ? heads.value : heads.value.filter(h => h.kind === cat.value))
</script>

<style scoped>
.skill{cursor:pointer}
.skill:hover{border-color:var(--accent2)}
</style>
