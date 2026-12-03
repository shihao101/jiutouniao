// v8.4.1 I1：分页逻辑统一（原 Assets/Timeline 各自复制一份）
// 用法：const { page, pages, paged } = usePager(rows, 50)
import { computed, ref, watch } from 'vue'

export function usePager(rowsRef, perPage = 50) {
  const page = ref(1)
  const pages = computed(() => Math.max(1, Math.ceil((rowsRef.value?.length || 0) / perPage)))
  const paged = computed(() => {
    const r = rowsRef.value || []
    return r.slice((page.value - 1) * perPage, page.value * perPage)
  })
  // 数据变化导致页数缩小时回落（防空白页）
  watch(pages, (n) => { if (page.value > n) page.value = n })
  return { page, pages, paged }
}
