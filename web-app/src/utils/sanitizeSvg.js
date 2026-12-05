// v10.0.2 UI-02（修复指令 §五 UI-02）：SVG 白名单消毒器——
// tokenizing 状态机实现（非简单正则替换）：仅放行图形元素白名单，
// 剥离脚本/事件属性/外链资源/javascript: URL/foreignObject/非法嵌套。
// 浏览器与 Node 环境均可运行（纯字符串处理，便于 XSS 负向测试）。

const ALLOWED_TAGS = new Set([
  'svg', 'g', 'defs', 'title', 'desc', 'marker', 'clippath',
  'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
  'text', 'tspan', 'tref', 'textpath', 'use',
])
const DANGEROUS_TAGS = new Set(['script', 'foreignobject', 'iframe', 'object', 'embed', 'animate', 'set', 'animatetransform', 'handler'])
const SELF_CLOSING = new Set(['path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'use', 'stop'])

// 允许的属性白名单（坐标/样式几何/标识）；事件属性与 URL 承载属性一律剔除。
const ALLOWED_ATTRS = /^($|(d|cx|cy|r|rx|ry|x|y|x1|y1|x2|y2|width|height|points|fill|fill-opacity|stroke|stroke-width|stroke-opacity|stroke-dasharray|stroke-linecap|stroke-linejoin|opacity|transform|viewbox|preserveaspectratio|xmlns|xmlns:xlink|version|class|id|font-family|font-size|font-weight|text-anchor|dominant-baseline|offset|stop-color|stop-opacity|gradientunits|markerwidth|markerheight|refx|refy|orient|marker-end|marker-start|clip-path|fill-rule|clip-rule|dx|dy|rotate|textlength|lengthadjust|spreadmethod|fx|fy|gradienttransform|patternunits|mask|filter)$)$/i

function sanitizeAttrs(tag, attrs, errors) {
  const out = []
  // 属性解析：name=value（引号/无引号）与裸属性
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*("([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g
  let m
  while ((m = re.exec(attrs)) !== null) {
    const name = m[1].toLowerCase()
    const value = (m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : m[5] !== undefined ? m[5] : '')
    if (/^on/i.test(name)) {
      errors.push(`事件属性已移除: ${name}`)
      continue
    }
    if (!ALLOWED_ATTRS.test(name)) {
      errors.push(`非白名单属性已移除: ${name}="${value.slice(0, 40)}"`)
      continue
    }
    // URL 承载属性仅允许 fragment（#id）/相对 path，禁止 javascript:/data:/http(s):
    // 例外：xmlns/xmlns:xlink 为命名空间声明 URI（非资源引用，安全必需）。
    const v = value.trim()
    if (/^(href|xlink:href|src|style)$/i.test(name)) {
      errors.push(`URL 属性已移除: ${name}="${v.slice(0, 40)}"`)
      continue
    }
    if (!/^xmlns(:xlink)?$/i.test(name) && (/javascript:/i.test(v) || /^data:/i.test(v) || /^https?:/i.test(v))) {
      errors.push(`危险 URL 已移除: ${v.slice(0, 40)}`)
      continue
    }
    out.push(`${m[1]}="${value.replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/\n/g, ' ')}"`)
  }
  return out.join(' ')
}

/**
 * sanitizeSvg：输入不可信 SVG 文本，返回消毒后的 SVG 字符串（不含根 <svg> 时不消毒直接拒绝）。
 * @returns {{ svg: string, errors: string[] }}
 */
export function sanitizeSvg(raw) {
  const errors = []
  if (!raw || typeof raw !== 'string') return { svg: '', errors: ['输入为空'] }
  const body = raw.replace(/<\?xml[^>]*\?>/g, '').replace(/<!--[\s\S]*?-->/g, '')
  if (!/<svg[\s>]/i.test(body)) return { svg: '', errors: ['未检测到根 <svg> 元素'] }
  // 根元素锚定（拒绝文档片段注入）
  const rootStart = body.search(/<svg[\s>]/i)
  const openTags = []
  const out = []
  const tagRe = /<\/?([a-zA-Z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g
  tagRe.lastIndex = rootStart
  let m
  let lastEnd = rootStart
  let skipUntil = '' // v10.0.2：危险元素（script 等）连同内部内容整体跳过
  const appendText = (seg) => {
    if (!seg || skipUntil) return
    // 文本节点 HTML 转义——杜绝文本内容夹带标记（text/tspan 内正常文本保留）
    out.push(seg.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'))
  }
  while ((m = tagRe.exec(body)) !== null) {
    appendText(body.slice(lastEnd, m.index))
    lastEnd = m.index + m[0].length
    if (skipUntil) {
      const t2 = m[1].toLowerCase()
      if (m[0].startsWith('</') && t2 === skipUntil) skipUntil = '' // 危险元素闭合，恢复扫描
      continue // 危险元素内部的一切（文本/标签）全部丢弃
    }
    const isClose = m[0].startsWith('</')
    const tag = m[1].toLowerCase()
    const attrs = m[2] || ''
    if (isClose) {
      if (!ALLOWED_TAGS.has(tag)) continue
      const idx = openTags.lastIndexOf(tag)
      if (idx === -1) { errors.push(`非法闭合标签已移除: </${tag}>`); continue }
      openTags.length = idx // 弹出到匹配层级（未闭合的中间标签自动闭合）
      while (openTags.length > idx) { out.push(`</${openTags.pop()}>`) }
      out.push(`</${tag}>`)
      continue
    }
    if (DANGEROUS_TAGS.has(tag)) {
      errors.push(`危险元素已移除: <${tag}>`)
      if (!m[0].endsWith('/>') && !SELF_CLOSING.has(tag)) skipUntil = tag // 内容整体跳过
      continue
    }
    if (!ALLOWED_TAGS.has(tag)) {
      errors.push(`非白名单元素已移除: <${tag}>`)
      continue
    }
    const cleanAttrs = sanitizeAttrs(tag, attrs, errors)
    if (SELF_CLOSING.has(tag) || m[0].endsWith('/>')) {
      out.push(`<${tag}${cleanAttrs ? ' ' + cleanAttrs : ''}/>`)
    } else {
      out.push(`<${tag}${cleanAttrs ? ' ' + cleanAttrs : ''}>`)
      openTags.push(tag)
    }
  }
  appendText(body.slice(lastEnd))
  while (openTags.length) out.push(`</${openTags.pop()}>`)
  const svg = out.join('')
  if (!/<svg[\s>][\s\S]*<\/svg>/i.test(svg)) {
    return { svg: '', errors: [...errors, '消毒后无有效 SVG 内容'] }
  }
  return { svg, errors }
}
