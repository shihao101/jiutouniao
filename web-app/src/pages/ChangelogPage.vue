<template>
  <div class="page">
      <div class="pagehead"><h2>更新记录</h2><span class="sub">版本历史 · 与 Web 同源</span></div>
    <div class="card">
      <div v-for="c in CHANGELOG" :key="c.v">
        <h4 style="margin-bottom:6px">{{ c.v }} <span style="color:var(--muted);font-weight:400;font-size:11.5px">· {{ c.date }}</span></h4>
        <ul style="margin:0 0 16px 18px;font-size:12.5px;line-height:1.9;color:var(--text2)">
          <li v-for="i in c.items" :key="i">{{ i }}</li>
        </ul>
      </div>
    </div>
  </div>
</template>

<script setup>
// 版本规则（遇十进一）：末位递增，末位满 10 进位到前一位（如 2.9 的下一版是 3.0）。
// 每次发版必须递增 server/internal/version/version.go 的 App 常量，并在 data/changelog.js 补条目。
import { CHANGELOG } from '../data/changelog.js'
</script>
