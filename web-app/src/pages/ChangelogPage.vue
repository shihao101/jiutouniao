<template>
  <div class="page">
    <div class="pagehead"><h2>更新记录</h2><span class="sub">版本历史 · 与 Web 同源</span></div>
    <!-- v10.1.1：对齐 demo 时间线格式（竖线版本轴 + 类型彩色标签） -->
    <div class="card">
      <div v-for="c in CHANGELOG" :key="c.v" class="log-ver">
        <h3>{{ c.v }}<span class="date">{{ c.date }}</span></h3>
        <ul>
          <li v-for="(i, idx) in c.items" :key="idx">
            <span class="tag" :class="tagClass(i)">{{ tagName(i) }}</span>
            <span>{{ tagText(i) }}</span>
          </li>
        </ul>
      </div>
    </div>
  </div>
</template>

<script setup>
// 版本规则（遇十进一）：末位递增，末位满 10 进位到前一位（如 2.9 的下一版是 3.0）。
// 每次发版必须递增 server/internal/version/version.go 的 App 常量，并在 data/changelog.js 补条目。
// v10.1.1：条目「新增：/修复：/安全：」前缀解析为彩色标签（demo 口径）
import { CHANGELOG } from '../data/changelog.js'

function tagOf(i) {
  const s = String(i || '')
  if (s.startsWith('新增：') || s.startsWith('新增:')) return { cls: 'tag-new', name: '新增', text: s.slice(3) }
  if (s.startsWith('修复：') || s.startsWith('修复:')) return { cls: 'tag-fix', name: '修复', text: s.slice(3) }
  if (s.startsWith('安全：') || s.startsWith('安全:')) return { cls: 'tag-sec', name: '安全', text: s.slice(3) }
  return { cls: 'tag-fix', name: '变更', text: s }
}
function tagClass(i) { return tagOf(i).cls }
function tagName(i) { return tagOf(i).name }
function tagText(i) { return tagOf(i).text }
</script>

<style scoped>
/* v10.1.1：版本时间线（demo 口径） */
.log-ver{border-left:2px solid var(--border);margin-left:6px;padding-left:20px;position:relative;padding-bottom:18px}
.log-ver::before{content:"";position:absolute;left:-6px;top:4px;width:10px;height:10px;border-radius:50%;
  background:var(--accent2);border:2px solid var(--bg2)}
.log-ver:last-child{padding-bottom:2px}
.log-ver h3{font-size:var(--fs-md);font-family:var(--mono)}
.log-ver .date{font-size:var(--fs-xs);color:var(--muted);margin-left:8px;font-family:inherit}
.log-ver ul{margin:8px 0 0 2px;list-style:none}
.log-ver li{font-size:var(--fs-sm);color:var(--text2);padding:3px 0;display:flex;gap:9px;align-items:flex-start}
.log-ver li .tag{flex-shrink:0;font-size:10.5px;font-weight:700;padding:1px 7px;border-radius:5px;height:18px;line-height:18px;margin-top:2px}
.tag-fix{background:var(--info-tint);color:var(--info)}
.tag-new{background:var(--ok-tint);color:var(--ok)}
.tag-sec{background:var(--danger-tint);color:var(--danger)}
</style>
