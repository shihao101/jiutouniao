// v10.0.2 UI-02（修复指令测试矩阵 T24）：SVG 安全 XSS 负向测试。
// 覆盖：script 标签 / onload·onerror 事件 / javascript: URL / 外部资源引用 /
// foreignObject / 非法嵌套 / 正常合法 SVG。
import test from 'node:test'
import assert from 'node:assert'
import { sanitizeSvg } from '../src/utils/sanitizeSvg.js'

const okGraph = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">
<path d="M1 1 L5 5" stroke="#fff"/><circle cx="5" cy="5" r="2" fill="#3fb950"/>
<text x="1" y="9">node-a</text></svg>`

test('T24 合法 SVG 保留', () => {
  const { svg, errors } = sanitizeSvg(okGraph)
  assert.ok(svg.includes('<path d="M1 1 L5 5"'), '路径必须保留')
  assert.ok(svg.includes('node-a'), '文本必须保留')
  assert.ok(svg.trim().startsWith('<svg') && svg.trim().endsWith('</svg>'))
  assert.deepEqual(errors, [])
})

test('T24 script 标签移除', () => {
  const { svg } = sanitizeSvg(okGraph.replace('</svg>', '<script>alert(1)</script></svg>'))
  assert.ok(!svg.toLowerCase().includes('<script'), 'script 必须被移除')
  assert.ok(!svg.toLowerCase().includes('alert'), '脚本内容不得残留')
})

test('T24 onload/onerror 事件属性移除', () => {
  const { svg } = sanitizeSvg(`<svg><rect onload="alert(1)" width="5" height="5"/><image src="x" onerror="alert(2)"/></svg>`)
  assert.ok(!/onload/i.test(svg), 'onload 必须被移除')
  assert.ok(!/onerror/i.test(svg), 'onerror 必须被移除')
})

test('T24 javascript: URL 移除', () => {
  const { svg } = sanitizeSvg(`<svg><a href="javascript:alert(1)"><rect width="5" height="5"/></a></svg>`)
  assert.ok(!/javascript:/i.test(svg), 'javascript: 必须被移除')
})

test('T24 外部资源引用移除', () => {
  const { svg } = sanitizeSvg(`<svg><image href="https://evil.example.net/x.png"/><rect width="5" height="5"/></svg>`)
  assert.ok(!/evil\.example\.net/.test(svg), '外链必须被移除')
})

test('T24 foreignObject 移除', () => {
  const { svg } = sanitizeSvg(okGraph.replace('</svg>', '<foreignObject><body><p>x</p></body></foreignObject></svg>'))
  assert.ok(!/foreignobject/i.test(svg), 'foreignObject 必须被移除')
})

test('T24 非法嵌套自动闭合不残留', () => {
  const { svg } = sanitizeSvg(`<svg><g><rect width="2" height="2"></g></svg>`)
  assert.ok(svg.includes('</g>'), 'g 正常闭合')
  assert.equal((svg.match(/<rect/g) || []).length, (svg.match(/<\/rect>/g) || []).length + (svg.match(/<rect[^>]*\/>/g) || []).length, 'rect 闭合平衡')
})

test('T24 无根 svg 输入拒绝', () => {
  const { svg } = sanitizeSvg('<div>not svg</div>')
  assert.equal(svg, '')
})
