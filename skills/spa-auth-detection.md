---
id: spa-auth-detection
title: SPA 认证态判定与用户提供 Cookie 验证（JS bundle API 提取 → Cookie 有效性实测）
tags: "SPA,单页应用,认证态,JS bundle,API 提取,cookie,带态测试,前端,s4,s5"
---
# SPA 认证态判定与用户提供 Cookie 验证（spa-auth-detection）

> 定位：目标首页 HTML 为 JS 空壳（`<div id="app">`/`<div id="root">` + JS bundle 引用，业务内容极少）时，认证态由客户端 JS 判定而非服务端 HTML 渲染——**HTML 字节比对不产生差异 ≠ 认证无效**。本技能把"怎么验证 Cookie 是否有效"从靠猜变成四步确定性流程。

## 一、什么时候用

| 信号 | 判定 |
|---|---|
| 首页 HTML 含 `<div id="app">`/`<div id="root">` 空壳 + JS bundle `<script>` 引用 | 疑似 SPA |
| 内联业务 HTML 极少（医生列表/文章正文/表格不在 HTML 里） | 确认 SPA |
| 带态 vs 匿名 HTML 字节级完全一致 | **SPA 认证态判定必须走本技能——HTML 比对不可用** |
| JS bundle 引用 CDN 路径（`a1.dxycdn.com/.../build/*.js`） | 同上 |

**反向**：HTML 直接含业务内容（`<table><tr><td>医生姓名</td></tr></table>` 等服务端渲染输出）= SSR/模板引擎 → authz-diff HTML 比对口径照常。

## 二、四步判定流程

### 第一步：确认目标为 SPA

```bash
# 检查首页 HTML 是否为空壳
curl -s https://target/ | head -50
# SPA 信号：<div id="root"></div> + <script src="...bundle.js">
# 非信号：<table>业务数据</table> 或 <div class="content">文章正文</div>
```

### 第二步：从 JS bundle 提取 API 路径

```bash
# 下载 JS bundle 文件（从 HTML 中的 <script src> 提取 URL）
curl -s "https://cdn.example.com/build/app.js" -o /tmp/bundle.js

# 提取 API 路径（grep fetch/axios/request 调用中的 URL 模式）
grep -oE '"/(api|v[0-9]|user|auth|member|session)[^"]*"' /tmp/bundle.js | sort -u > evidence/s4-spa-api-paths.txt

# 补充：提取 fetch/axios 调用
grep -oP '(fetch|axios\.(get|post|put|delete))\s*\(\s*["\x27]([^"\x27]+)' /tmp/bundle.js | grep -oP '["\x27]\K[^"\x27]+' >> evidence/s4-spa-api-paths.txt

# 补充：提取 baseURL 前缀
grep -oP 'baseURL\s*[:=]\s*["\x27]([^"\x27]+)' /tmp/bundle.js

# 所有路径 sort -u 去重后 update_coverage 登记
```

**产出**：API 端点清单写入 `evidence/s4-spa-api-paths.txt`，逐条 update_coverage（category=asset，vuln_class=资产测绘·SPA API 提取）。

### 第三步：用 Cookie 调 API 判定认证态

```bash
# 对每个 API 端点，带 Cookie 调用
curl -s -H "Cookie: DXY-COM-AUTH-TOKEN=...; csrfToken=..." \
     -H "User-Agent: Mozilla/5.0 ..." \
     -H "Referer: https://target/" \
     "https://target/api/user/info" | python3 -m json.tool

# 判定
# 200 + 用户数据（昵称/ID/角色） = Cookie 有效，认证态成立
# 302 → 登录页 = Cookie 无效（域不匹配/过期/该子域不共享）
# 401/403 = Cookie 被拒
# 404 = 端点不存在（API 路径提取有误）
```

### 第四步：匿名对照 + 结论修正

```bash
# 不带 Cookie 调同一 API
curl -s "https://target/api/user/info" | python3 -m json.tool

# 差异 = 门控判定（API 层面，不是 HTML 层面）
# 带 Cookie 返回用户数据，匿名返回 401 → 门控有效 + Cookie 有效
# 两者一致 → Cookie 无效或 API 不需要认证
```

**结论修正规则**：
- API 返回用户信息 → S0 结论修正为 **S1（有凭据）**，update_finding 补登记，后续测试转 session-state-chain 带态流程
- API 无差异 → Cookie 对此域/此目标确实无效，记录 blocker 码（notes 附 base64 解码的 token 域信息）

## 三、红队视角：Cookie 结构解析

用户提供或捕获的 Cookie 可能包含以下结构（以 DXY-COM-AUTH-TOKEN 为例）：

```
base64 解码后格式：A=<用户ID>,B=<用户名>,C=<租户>,D=<头像URL>,G=<登录IP>,L=<时间戳>,M=<时间戳>,N=<签名>,O=<追加字段>,Q=<标志>
```

| 字段 | 红队利用 |
|---|---|
| A=用户 ID | IDOR 测试的 UID 枚举基准 |
| B=用户名 | 用户名枚举 → 弱口令尝试 |
| D=头像 URL | 资源路径模式 → 可能泄露其它用户头像/文件 |
| G=登录 IP | 判断是否有 IP 绑定（换 IP 测试会话是否失效） |
| L/M=时间戳 | 判断 token 有效期（过期时间 - 签发时间） |
| N=签名 | 签名算法（HMAC/RSA？）→ jwt-crypto 伪造前置 |

**操作**：解码结果不写入报告（可能含真实用户信息），仅用于判定 token 结构与有效期。

## 四、实战视角：常见 SPA 认证模式

| 模式 | 判定方法 | 带态测试路径 |
|---|---|---|
| Cookie + 服务端 Session | API 返回 Set-Cookie → 后续请求带同一 Cookie | session-state-chain |
| JWT in localStorage | JS bundle 中有 `localStorage.getItem('token')` → API 调用带 `Authorization: Bearer <jwt>` | 从 localStorage 提取 JWT → 请求带 Bearer 头 |
| JWT in Cookie | Cookie 名含 `jwt`/`token`/`access_token` | 同 Cookie 流程 |
| API Key in JS | bundle 中有硬编码 API key（grep AKID/secret/api_key） | credential-extraction 技能承接 |
| OAuth token | bundle 中有 OAuth 授权 URL → 捕获 code → 换 token | oauth-sso-flow 技能承接 |

## 五、红线

- API 提取只做端点发现（广度）与认证态判定，**漏洞利用按 S5 正常编排**，不跳阶段
- Cookie 解码结果不写入报告/finding（可能含真实用户信息——只用于结构判定）
- 用户提供的 Cookie 先经 `request_credential` 入库（掩码登记），再按本技能验证——禁止明文入 notes/detail
- SPA 判定结论须有证据：HTML 首页快照 + JS bundle 路径 + API 端点清单，三项齐全才可判定"认证态走 API 不走 HTML"
