// v10.0.2 统一 API 适配层（修复指令 UI-03）：单一请求路径——所有请求经 api.js
// 统一入口（Bearer 认证/401 登出/非 JSON 守卫/AbortController 超时），本层只做
// v9.9.1+ 治理接口的端点组装；业务组件不得各自拼 API 地址。
import { api } from '../api.js'

export { api }

// v9.9.1 后端治理能力只读投影
export const identityAPI = {
  list: (pid) => api(`/api/projects/${pid}/identities`),
}
export const rtCardAPI = {
  list: (pid) => api(`/api/projects/${pid}/rt-cards`),
}
export const auditAPI = {
  list: (pid) => api(`/api/projects/${pid}/audit-events`),
}
export const permitAPI = {
  list: (pid) => api(`/api/projects/${pid}/permits`),
}
export const taskGraphAPI = {
  get: (pid, stage) => api(`/api/projects/${pid}/task-graph/${stage}`),
}
// 预留：引擎级耗时/成功率只读端点（/engines/runtime）后端尚未开放——EngineCenterPage「待接入」块开放后接线，勿删
export const enginesRuntimeAPI = {
  get: (pid) => api(`/api/projects/${pid}/engines/runtime`),
}
export const sandboxAPI = {
  list: (pid) => api(`/api/projects/${pid}/sandboxes`),
}
// v10.0.2（P1-05）：红队卡创建/撤销（写路径经后端治理）
export const rtCardWriteAPI = {
  create: (pid, body) => api(`/api/projects/${pid}/rt-cards`, 'POST', body),
  revoke: (pid, cardId) => api(`/api/projects/${pid}/rt-cards/${cardId}/revoke`, 'POST', {}),
}
// v10.0.2（UI-03）：报告/交付物端点组（统一认证/超时/401 收口；X-Total-Count
// 元数据以 __total 注入 items——loadFiles 分窗取数口径不变）
export const reportAPI = {
  filesMeta: (pid, dirs, opts = {}) => api(`/api/projects/${pid}/files?dirs=${dirs}`, 'GET', null, { ...opts, raw: true })
    .then((r) => r.ok
      ? { total: parseInt(r.headers.get('X-Total-Count') || '0', 10) || 0, items: r.json ? [] : [], _r: r }
      : { total: 0, items: [] })
    .then(async (m) => {
      if (m._r) { m.items = (await m._r.json()) || []; delete m._r }
      return m
    }),
  file: (pid, path) => api(`/api/projects/${pid}/file?path=${encodeURIComponent(path)}`),
  report: (pid) => api(`/api/projects/${pid}/report`),
}
