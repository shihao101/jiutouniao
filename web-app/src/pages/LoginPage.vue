<template>
  <div class="login-wrap">
    <div class="login-card">
      <!-- v10.1：去除双标题/双副标题（原 pagehead「登录」与下方品牌区重复，审计 D-1） -->
      <div class="login-brand">
        <span class="sigil">九</span>
        <h2>九头鸟（鬼車）</h2>
        <p>渗透测试智能体 · 仅限书面授权使用</p>
      </div>
      <label class="fld" for="login-user">账号</label>
      <input id="login-user" v-model="user" placeholder="请输入账号" autocomplete="username" @keyup.enter="login">
      <label class="fld" for="login-pass">密码</label>
      <input id="login-pass" v-model="pass" type="password" @keyup.enter="login">
      <label class="fld" for="login-captcha">验证码</label>
      <div style="display:flex;gap:8px;align-items:center">
        <input id="login-captcha" v-model="captcha" style="flex:1" @keyup.enter="login">
        <img v-if="captchaSvg" :src="captchaSvg" style="height:36px;border-radius:6px;cursor:pointer" title="点击刷新" @click="loadCaptcha">
      </div>
      <p v-if="err" style="color:var(--red);font-size:12px;margin-top:8px">{{ err }}</p>
      <button class="primary lg" style="width:100%;margin-top:14px" @click="login">登 录</button>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { session } from '../stores/session.js'
import { projects } from '../stores/projects.js'

const router = useRouter()
const user = ref(''), pass = ref(''), captcha = ref(''), err = ref('')
const captchaSvg = ref('')
let captchaId = ''

async function loadCaptcha() {
  // v10.0.2（UI-03）：captcha 迁移统一 client（login POST 保留独立——口令语义在会话建立前）
  const j = await import('../api/client.js').then(m => m.api('/api/captcha'))
  captchaId = j.captcha_id
  captchaSvg.value = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(j.svg)))
  captcha.value = ''
}
async function login() {
  err.value = ''
  try {
    const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: user.value, password: pass.value, captcha_id: captchaId, captcha_code: captcha.value }) })
    const j = await r.json()
    if (!r.ok) { err.value = j.error || '登录失败'; await loadCaptcha(); return }
    session.setAuth(j.token, j.user)
    await projects.loadList()
    const last = localStorage.getItem('jt_last_project')
    if (last && projects.list.some(p => p.id === last)) { await projects.select(last); router.push('/workbench') }
    else router.push('/')
  } catch (e) { err.value = e.message }
}
onMounted(loadCaptcha)
</script>

<style scoped>
.login-wrap{height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg)}
.login-card{width:360px;background:var(--bg2);border:1px solid var(--border);border-radius:14px;padding:26px}
.fld{display:block;color:var(--muted);font-size:12px;margin:10px 0 4px}
input{width:100%}
/* v10.1：品牌区居中 + 深青徽标（demo 口径） */
.login-brand{display:flex;flex-direction:column;align-items:center;gap:8px;margin-bottom:18px}
.login-brand .sigil{width:44px;height:44px;border-radius:10px;display:grid;place-items:center;color:#fff;
  background:linear-gradient(135deg,var(--brand-strong),var(--brand-deep));font-size:20px;font-weight:800;font-family:var(--mono)}
.login-brand h2{font-size:var(--fs-lg);font-weight:700}
.login-brand p{font-size:var(--fs-xs);color:var(--muted)}
</style>