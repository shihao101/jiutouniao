// BUG-V101-014 回归（用户实报：项目操作菜单改审批策略必报
// "auto_approve 仅支持 manual / l1 / all"）：
// v10.1.0 顶栏重构（012bb68）把策略切换收进菜单时载荷键名误写为 policy，
// 后端 handlePolicy 解析 auto_approve → 收到空串 → 四档全部 400。
// 本测试锁定前后端字段名契约（源码级断言，与代码库治理断言风格一致）。
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')

test('TopBar setPolicy 载荷键名为 auto_approve（后端契约）', () => {
  const src = readFileSync(join(ROOT, 'web-app/src/components/TopBar.vue'), 'utf-8')
  if (!/auto_approve:\s*policy/.test(src)) {
    throw new Error('TopBar.vue setPolicy 必须发送 { auto_approve: policy }——BUG-V101-014 回归')
  }
  if (/'POST',\s*\{\s*policy\s*\}/.test(src)) {
    throw new Error('TopBar.vue 不得发送 { policy } 载荷（字段名与后端 auto_approve 不符）')
  }
})

test('创建页同口径使用 auto_approve 键（契约一致性锚）', () => {
  const src = readFileSync(join(ROOT, 'web-app/src/pages/CreateProjectPage.vue'), 'utf-8')
  if (!/auto_approve:\s*f\.policy/.test(src)) {
    throw new Error('CreateProjectPage.vue 应发送 auto_approve 键（与 TopBar 同契约）')
  }
})
