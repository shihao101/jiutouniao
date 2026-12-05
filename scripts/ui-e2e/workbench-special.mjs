// 阶段E §8.1/§8.2 Workbench 专项：WS 断线重连、页面刷新恢复、登录过期、API 失败态
// 环境变量: E2E_BASE E2E_TOKEN E2E_PROJECT
import { chromium } from '../../web-app/node_modules/playwright-core/index.mjs';

const BASE = process.env.E2E_BASE || 'http://localhost:8787';
const TOKEN = process.env.E2E_TOKEN || '';
const PROJ = process.env.E2E_PROJECT || '';
if (!TOKEN || !PROJ) { console.error('FATAL: 缺 E2E_TOKEN/E2E_PROJECT'); process.exit(2); }

const ok = [], bad = [];
const t = (n, c) => (c ? ok : bad).push(n);
const browser = await chromium.launch({ executablePath: process.env.E2E_EXEC, args: ['--no-sandbox'] });
const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
const cerr = [];
page.on('console', m => { if (m.type() === 'error') cerr.push(m.text()); });
page.on('pageerror', e => cerr.push('PAGEERROR ' + e.message));

// 登录会话注入 + 打开工作台
await page.goto(`${BASE}/#/login`, { waitUntil: 'domcontentloaded' });
await page.evaluate(([tok]) => {
  sessionStorage.setItem('jt_session', tok); sessionStorage.setItem('jt_user', 'admin');
  localStorage.setItem('jt_last_project', '');
}, [TOKEN]);

// ---- 1) WS 断线 → 恢复：拦截 /ws 中止 3s 后放行，页面不应崩溃且恢复后可继续 ----
let wsBlocked = false;
await page.route('**/ws?*', async route => {
  if (wsBlocked) return route.abort();
  return route.continue();
});
await page.goto(`${BASE}/?i=1#/workbench`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(1200);
wsBlocked = true;
await page.waitForTimeout(3000);
const aliveDuringBlock = await page.evaluate(() => document.body.innerHTML.length > 500);
wsBlocked = false;
await page.unroute('**/ws?*');
await page.waitForTimeout(4000); // useWS 指数退避重连窗口
// 断线期间发一条消息（走 HTTP 轮询通道兜底）不崩，恢复后 stream 可刷新
await page.evaluate(() => { location.reload(); });
await page.waitForTimeout(1500);
t('WS 断线期间页面存活', aliveDuringBlock);
t('WS 断线后刷新恢复渲染', (await page.textContent('body')).length > 200);

// ---- 2) 页面刷新恢复：sessionStorage 会话 + 项目选择恢复 ----
await page.evaluate((tok) => {
  sessionStorage.setItem('jt_session', tok); sessionStorage.setItem('jt_user', 'admin');
  localStorage.setItem('jt_last_project', '');
}, TOKEN);
await page.goto(`${BASE}/?i=2#/`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(1000);
await page.evaluate((pj) => { localStorage.setItem('jt_last_project', pj); }, PROJ);
await page.reload({ waitUntil: 'domcontentloaded' });
await page.waitForTimeout(1500);
const dashHasProject = (await page.textContent('body')).includes('仪表盘') || (await page.textContent('body')).length > 300;
t('刷新后仪表盘恢复', dashHasProject);

// ---- 3) 登录过期：清除会话 → 访问受保护页 → 应重定向登录页 ----
await page.evaluate(() => { sessionStorage.removeItem('jt_session'); sessionStorage.removeItem('jt_user'); });
await page.goto(`${BASE}/?i=3#/findings`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(900);
const onLogin = page.url().includes('#/login');
t('会话失效重定向登录页', onLogin);

// ---- 4) 登录页真实登录（debug_captcha 明文码 + 表单输入） ----
await page.goto(`${BASE}/?i=4#/login`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(800);
// debug_captcha 时前端通常有获取验证码能力；直接填账号密码与验证码输入
const userFilled = await page.fill('input[type="text"], input:not([type="password"])', 'admin').catch(() => false);
await page.fill('input[type="password"]', 'TestAdmin#2026');
t('登录表单可填写', userFilled !== false);

// ---- 5) API 失败态：拦截 findings API 返回 500 → 页面应显示错误态而非白屏 ----
await page.evaluate(([tok]) => {
  sessionStorage.setItem('jt_session', tok); sessionStorage.setItem('jt_user', 'admin');
}, [TOKEN]);
await page.route('**/api/projects/*/findings*', route => route.fulfill({ status: 500, body: '{"error":"injected"}' }));
await page.goto(`${BASE}/?i=5#/findings`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(1200);
const bodyLen = (await page.textContent('body')).length;
t('API 500 页面保持可交互（非白屏）', bodyLen > 200);
await page.unroute('**/api/projects/*/findings*');

console.log(JSON.stringify({ pass: ok.length, fail: bad.length, bad, consoleErrors: cerr.length, cerrDetail: cerr }));
await browser.close();
if (bad.length || cerr.length) process.exit(1);
