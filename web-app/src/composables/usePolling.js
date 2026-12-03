// v10.0.0（方案 01-WEB-UI-V1.0 §6.4）：有节流和错误处理的轮询适配——
// 页面挂载期间周期刷新，错误不中断后续轮询；组件卸载/项目切换即停。
import { onMounted, onUnmounted } from 'vue'

export function usePolling(fn, ms = 30000) {
  let timer = null
  const tick = () => { try { fn() } catch { /* 轮询失败不中断 */ } }
  const start = () => { if (!timer) timer = setInterval(tick, ms) }
  const stop = () => { clearInterval(timer); timer = null }
  onMounted(start)
  onUnmounted(stop)
  return { start, stop }
}
