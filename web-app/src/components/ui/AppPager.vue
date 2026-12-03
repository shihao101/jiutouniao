<template>
  <!-- v8.4.1 I1：分页控件统一（Assets/Timeline 同款形态） -->
  <div v-if="pages > 1" class="pager">
    <button class="small" :disabled="page <= 1" @click="$emit('update:page', page - 1)">上一页</button>
    <span>第 {{ page }} / {{ pages }} 页 · 共 {{ total }} 条</span>
    <button class="small" :disabled="page >= pages" @click="$emit('update:page', page + 1)">下一页</button>
  </div>
</template>

<script setup>
defineProps({
  page: { type: Number, required: true },
  pages: { type: Number, required: true },
  total: { type: Number, required: true },
})
defineEmits(['update:page'])
</script>

<style scoped>
.pager{display:flex;gap:10px;align-items:center;padding:10px 4px;color:var(--muted);font-size:11.5px}
</style>
