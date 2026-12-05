// 统一 API 封装：Bearer 令牌、401 自动跳登录、错误抛出
import { session } from './stores/session.js'

// v10.0.1（P1-05）：请求级超时（AbortController 30s）——挂死接口不再无限等待
// v10.0.2（UI-03）：opts 支持 signal（项目切换取消旧请求）
export async function api(path, method = 'GET', body, opts = {}) {
  const opt = { method, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + session.token } }
  if (body) opt.body = JSON.stringify(body)
  if (opts && opts.signal) opt.signal = opts.signal
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), 30000)
  opt.signal = ctrl.signal
  let r
  try {
    r = await fetch(path, opt)
  } catch (e) {
    throw new Error('网络请求失败（超时或断连）')
  } finally {
    clearTimeout(timer)
  }
  if (r.status === 401) {
    session.logout()
    throw new Error('未登录或会话过期')
  }
  // v5.7.4：非 JSON 响应守卫——服务端老版本对新增路由回纯文本 404（「404 page not found」）、
  // 网关/代理回 HTML 错误页时，裸 r.json() 会把 SyntaxError 原文（Unexpected non-whitespace
  // character after JSON at position 4）直接抛给用户，看不出根因（实证：v5.4.0 新增路由打到
  // 半升级部署的老服务端）。改为先 text 后 parse，失败抛含状态码与响应片段的友好提示。
  if (opts && opts.raw) return r // v10.0.2：raw 口径返回完整 Response（headers 语义）
  const text = await r.text()
  let j
  try {
    j = JSON.parse(text)
  } catch (e) {
    const snippet = text.slice(0, 80).replace(/\s+/g, ' ').trim() || '(空响应)'
    throw new Error(`服务端返回了非 JSON 响应（HTTP ${r.status}）——多为前端与服务端版本不一致（请升级服务端）或网关拦截；响应片段: ${snippet}`)
  }
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status))
  return j
}

export function wsUrl(projectId) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  return `${proto}://${location.host}/ws?project=${projectId}&token=${encodeURIComponent(session.token)}`
}
