<template>
  <div class="page">
      <div class="pagehead"><h2>技能库</h2><span class="sub">横排分类 · 搜索跨类过滤</span></div>
    <!-- v8.0.0：技能库/组织级教训各自横排二级目录（样式 A·pill 胶囊） -->
    <div style="display:flex;gap:12px;align-items:center;margin-bottom:12px;flex-wrap:wrap">
      <input v-model="q" placeholder="搜索技能（如：注入 / LLM / 横向 / 提权 / 报告）" style="max-width:420px">
      <span style="font-size:11.5px;color:var(--muted)">分类按 manifest stage_fit / tags 聚合；搜索框跨分类过滤</span>
    </div>

    <div class="pillrow">
      <button v-for="c in skillCats" :key="c.k" class="pill" :class="{on: skillCat===c.k}" @click="skillCat=c.k">{{ c.label }}（{{ c.n }}）</button>
    </div>
    <div class="grid2">
      <div v-for="s in skillList" :key="s.id" class="card skill" @click="session.showModal('技能 · ' + s.id + ' · ' + s.title, skillDetail(s))">
        <b class="mono">{{ s.id }}</b> · {{ s.title }}
        <span v-if="s.risk_profile" class="chip" style="color:var(--gold);margin-left:6px">{{ s.risk_profile }}</span>
        <div style="margin-top:6px"><span v-for="t in (s.tags || [])" :key="t" class="chip">{{ t }}</span></div>
        <!-- v10.0.0（UI-11）：输入/输出契约与超时预算（v9.9.0 死注入修复后真实透出） -->
        <div v-if="s.inputs_schema || s.outputs_schema || s.timeout_budget" style="color:var(--muted);font-size:11px;margin-top:5px">
          <span v-if="s.inputs_schema">入参 {{ Object.keys(s.inputs_schema).length }}</span>
          <span v-if="s.outputs_schema"> · 出参 {{ Object.keys(s.outputs_schema).length }}</span>
          <span v-if="s.timeout_budget"> · 超时预算 {{ s.timeout_budget }}s</span>
        </div>
        <div style="color:var(--muted);font-size:11.5px;margin-top:5px">完整剧本 {{ (s.body || '').length }} 字 · 点击查看</div>
      </div>
      <div v-if="!skillList.length" class="card" style="color:var(--muted);font-size:12px">该分类暂无技能</div>
    </div>

    <!-- 组织级教训（record_lesson 登记）——横排分类 -->
    <h4 style="margin:20px 0 8px">组织级教训（{{ lessons.length }}）—— 跨项目脱敏经验</h4>
    <div class="pillrow">
      <button v-for="c in lessonCats" :key="c.k" class="pill" :class="{on: lessonCat===c.k}" @click="lessonCat=c.k">{{ c.label }}（{{ c.n }}）</button>
    </div>
    <div class="card">
      <div v-if="!lessonList.length" style="color:var(--muted);font-size:12px;padding:4px 0">该分类暂无教训（项目收口/失败复盘时由智能体登记，引擎自动校验脱敏）</div>
      <ul style="font-size:12.5px;line-height:1.8;margin:4px 0 0;padding-left:18px">
        <li v-for="l in lessonList" :key="l.id">{{ l.text }}<span v-if="l.tags" class="chip" style="margin-left:6px">{{ l.tags }}</span></li>
      </ul>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../api.js'
import { session } from '../stores/session.js'

// v10.0.0（UI-11）：弹窗正文带契约段——输入/输出 Schema 与超时预算真实渲染
function skillDetail(s) {
  const parts = [s.body || '']
  if (s.inputs_schema || s.outputs_schema || s.timeout_budget) {
    parts.push('\n─────\n【输入/输出契约】')
    if (s.timeout_budget) parts.push('超时预算：' + s.timeout_budget + 's')
    if (s.inputs_schema) parts.push('输入 Schema：' + JSON.stringify(s.inputs_schema))
    if (s.outputs_schema) parts.push('输出 Schema：' + JSON.stringify(s.outputs_schema))
  }
  return parts.join('\n')
}

const skills = ref([]), lessons = ref([]), q = ref('')
const skillCat = ref('all'), lessonCat = ref('all')

// v8.0.0 分类聚合：技能按 stage_fit（S1-S8/专项）+ tags 关键字（红队链）；
// 教训按 tags/文本语义归一（打法有效/打法无效/环境限制/流程缺陷/其他）
const REDTEAM_RE = /(webshell|内存马|持久化|隧道|提权|横向|后渗透|密码|口令|爆破|凭据|红队|内网 lateral|域)/i
const skillCats = computed(() => {
  const defs = [
    { k: 'all', label: '全部' }, { k: 's1', label: 'S1 侦察' }, { k: 's2', label: 'S2 测绘' },
    { k: 's3', label: 'S3 计划' }, { k: 's4', label: 'S4 发现' }, { k: 's5', label: 'S5 利用' },
    { k: 's6', label: 'S6 后渗透' }, { k: 's7', label: 'S7 收尾' }, { k: 's8', label: 'S8 报告' },
    { k: 'spec', label: '专项' }, { k: 'redteam', label: '红队链' },
  ]
  return defs.map(c => ({ ...c, n: skills.value.filter(x => inCat(x, c.k)).length })).filter(c => c.k === 'all' || c.n > 0)
})
const lessonCats = computed(() => {
  const defs = [
    { k: 'all', label: '全部' }, { k: 'works', label: '打法有效' }, { k: 'fails', label: '打法无效' },
    { k: 'env', label: '环境限制' }, { k: 'flow', label: '流程缺陷' }, { k: 'other', label: '其他' },
  ]
  return defs.map(c => ({ ...c, n: lessons.value.filter(l => lessonIn(l, c.k)).length })).filter(c => c.k === 'all' || c.n > 0)
})
function inCat(s, k) {
  const fit = (s.stage_fit || []).map(x => x.toLowerCase())
  const tagstr = (s.tags || []).join(' ') + ' ' + (s.body || '').slice(0, 400)
  if (k === 'all') return true
  if (k === 'spec') return fit.some(x => x.startsWith('spec'))
  if (k === 'redteam') return REDTEAM_RE.test(tagstr)
  return fit.includes(k)
}
function lessonIn(l, k) {
  const t = (l.tags || '') + ' ' + (l.text || '')
  if (k === 'all') return true
  if (k === 'works') return /有效|成功|可复现|命中|bypass|绕过/.test(t)
  if (k === 'fails') return /无效|失败|未命中|不可用|误报|不成立/.test(t)
  if (k === 'env') return /环境|通道|代理|不可达|额度|配额|限速/.test(t)
  if (k === 'flow') return /流程|门|对账|收口|台账|状态/.test(t)
  return !/有效|成功|可复现|命中|bypass|绕过|无效|失败|未命中|不可用|误报|不成立|环境|通道|代理|不可达|额度|配额|限速|流程|门|对账|收口|台账|状态/.test(t)
}
const skillList = computed(() => skills.value.filter(s => inCat(s, skillCat.value) && (!q.value || (s.title + s.id + (s.tags || []).join()).toLowerCase().includes(q.value.toLowerCase()))))
const lessonList = computed(() => lessons.value.filter(l => lessonIn(l, lessonCat.value)))

onMounted(async () => {
  skills.value = (await api('/api/skills')) || []
  try { lessons.value = (await api('/api/lessons')) || [] } catch (e) {}
})
</script>

<style scoped>
.skill{cursor:pointer}
.skill:hover{border-color:var(--accent2)}
.pillrow{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.pill{border:1px solid var(--border);background:var(--bg);color:var(--text);border-radius:999px;padding:5px 14px;font-size:12.5px;cursor:pointer}
.pill:hover{border-color:var(--accent2)}
.pill.on{background:var(--accent);border-color:var(--accent);color:#0d1117;font-weight:600}
</style>
