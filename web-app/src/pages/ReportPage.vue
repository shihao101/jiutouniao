<template>
  <div class="page">
      <div class="pagehead"><h2>报告</h2><span class="sub">攻击路径图 · report.md · 结项导出</span></div>
    <!-- v10.1：S8 交付物四件套状态清单（已生成/待生成如实标记，不伪造空文件） -->
    <div class="card" style="margin-bottom:12px">
      <h4>S8 交付物四件套 <span class="hint" style="font-weight:400;margin-left:6px">结项自动导出，缺失项如实标记</span></h4>
      <div class="deliv-grid">
        <div v-for="d in delivs" :key="d.name" class="deliv-item" :class="d.status">
          <span class="deliv-ic"><component :is="d.status === 'ok' ? Check : d.status === 'pending' ? Clock3 : X" :size="15" /></span>
          <div style="flex:1;min-width:0"><div class="deliv-name">{{ d.name }}</div><div class="deliv-ds">{{ d.desc }}</div></div>
          <span class="badge" :class="d.status === 'ok' ? 'done' : d.status === 'pending' ? 'pending' : 'failed'">
            {{ d.status === 'ok' ? '已生成' : d.status === 'pending' ? '待生成' : '未生成' }}
          </span>
        </div>
      </div>
    </div>
    <!-- v3.7.0 攻击路径图（交付视图）：graphviz 渲染的 SVG，缺省自动隐藏；v10.1 复用 AppGraph -->
    <div class="card" style="margin-bottom:12px" v-if="graphSvg">
      <h4>攻击路径图 <span class="hint" style="font-weight:400;margin-left:6px">黑板事实缝合，attack-graph</span></h4>
      <AppGraph :svg="graphSvg" />
    </div>
    <div class="card">
      <h4>渗透测试报告（report.md，阶段 8 交付）</h4>
      <!-- v6.9.0（S8-⑧）导出区：findings.json / findings.sarif 结项导出物的一键下载——
           移交附件说明（S8-3）承诺的移交物此前仅通用 file API 可达，UI 层断链 -->
      <div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <button class="small" @click="downloadExport('findings.json')">下载 findings.json</button>
        <button class="small" @click="downloadExport('findings.sarif')">下载 findings.sarif</button>
        <span style="font-size:var(--fs-xs);color:var(--text2)">{{ exportHint }}</span>
      </div>
      <pre style="white-space:pre-wrap;word-break:break-all;font-size:12.5px;margin-top:10px">{{ content }}</pre>
    </div>
  </div>
</template>

<script setup>
import { ref, watch, onMounted, computed } from 'vue'
import { Check, Clock3, X } from 'lucide-vue-next'
import { projects } from '../stores/projects.js'
import { reportAPI } from '../api/client.js'
import AppGraph from '../components/ui/AppGraph.vue'
import { sanitizeSvg } from '../utils/sanitizeSvg.js'

const content = ref('报告尚未生成。')
const graphSvg = ref('')
const exportHint = ref('结项后自动导出（findings.json / findings.sarif 2.1.0）')

// v3.7.0 攻击路径图：读 deliverables/attack-graph.svg（graphviz 渲染；无 graphviz 环境时自动隐藏）
// v10.0.0（方案 §9.1 请求失败项）：先查文件清单再取内容——未生成时不再发起 404 请求
//（浏览器把 fetch 404 记入 console；E2E 口径 console 错误必须为 0）。
async function loadGraph() {
  graphSvg.value = ''
  if (!projects.currentId) return
  try {
    // v10.0.2（UI-03）：统一 API Client（认证注入/超时/401/错误处理收口）
    // BUG-V101-002 修复（v10.1.0 全流程验证，历史 BUG-CAND-17）：reportAPI.files 不存在
    // （client.js 仅有 filesMeta/file/report），同步 TypeError 被 try/catch 吞掉——
    // 攻击路径图永远不渲染。改用 filesMeta（同源响应 shape：[{path:...}]）。
    const files = await reportAPI.filesMeta(projects.currentId, 'deliverables').catch(() => [])
    if (!(files || []).some(f => f.path === 'deliverables/attack-graph.svg')) return
    const j = await reportAPI.file(projects.currentId, 'deliverables/attack-graph.svg').catch(() => ({}))
    const svg = sanitizeSvg(j.content || '')
    if (svg) graphSvg.value = svg
  } catch (e) {}
}
// v6.9.0（S8-⑧）导出下载：走通用 file API 取文本内容，Blob 触发浏览器下载；
// 结项前导出物未生成时如实提示（不伪造空文件）。
async function downloadExport(name) {
  if (!projects.currentId) return
  try {
    let j
    try {
      j = await reportAPI.file(projects.currentId, name)
    } catch (e) {
      exportHint.value = `${name} 尚未导出（项目结项时自动生成）。`
      return
    }
    const blob = new Blob([j.content || ''], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
    exportHint.value = `${name} 已开始下载。`
  } catch (e) {
    exportHint.value = '下载失败：' + e.message
  }
}
async function load() {
  if (!projects.currentId) { content.value = '选择项目后显示报告。'; return }
  try {
    const j = await reportAPI.report(projects.currentId).catch(() => ({ exists: false }))
    reportExists.value = !!(j && j.exists)
    content.value = j && j.exists && j.content ? j.content : '报告尚未生成（阶段 8 交付）。'
  } catch (e) { content.value = '加载失败：' + e.message }
}
onMounted(() => { load(); loadGraph(); projects.loadFiles().catch(() => {}) })
watch(() => projects.currentId, () => { load(); loadGraph(); projects.loadFiles().catch(() => {}) })

// v10.1：S8 四件套状态——report.md 以 report API exists 为准；其余以交付物文件清单为准
const reportExists = ref(false)
const delivs = computed(() => {
  const files = projects.files || []
  const has = p => files.some(f => f.path === p)
  return [
    { name: 'report.md', desc: 'S8 交付 · 渗透测试报告全文', status: reportExists.value ? 'ok' : 'pending' },
    { name: 'findings.json', desc: '结项导出 · 结构化发现', status: has('findings.json') ? 'ok' : 'pending' },
    { name: 'findings.sarif', desc: '结项导出 · SARIF 2.1.0', status: has('findings.sarif') ? 'ok' : 'pending' },
    { name: 'deliverables/attack-graph.svg', desc: '黑板事实缝合 · 攻击路径图', status: has('deliverables/attack-graph.svg') ? 'ok' : 'pending' },
  ]
})
</script>
<style scoped>
/* v10.1：S8 交付物四件套清单 */
.deliv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:10px}
@media (max-width:900px){.deliv-grid{grid-template-columns:1fr}}
.deliv-item{display:flex;align-items:center;gap:12px;border:1px solid var(--border);border-radius:var(--r-sm);padding:12px 14px;background:var(--bg)}
.deliv-ic{width:30px;height:30px;border-radius:var(--r-sm);display:grid;place-items:center;flex-shrink:0}
.deliv-item.ok .deliv-ic{background:var(--ok-tint);color:var(--green)}
.deliv-item.pending .deliv-ic{background:var(--warn-tint);color:var(--gold)}
.deliv-name{font-weight:600;font-size:var(--fs-sm);font-family:var(--mono);word-break:break-all}
.deliv-ds{font-size:var(--fs-xs);color:var(--muted)}
</style>
