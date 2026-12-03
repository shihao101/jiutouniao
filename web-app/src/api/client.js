// v10.0.0 统一 API 适配层（方案 01-WEB-UI-V1.0 §6.2）：
// 单一请求路径——所有请求经 api.js 统一入口（Bearer 认证/401 登出/非 JSON 守卫/错误抛出），
// 本层只做 v9.9.1 治理接口的端点组装，不再各自 fetch。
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
