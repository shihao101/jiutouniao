---
id: oauth-sso-flow
title: OAuth/SSO 认证流测试（code→token 交换 / SAML 断言 / OIDC / 跨域身份传播）
tags: "oauth,sso,saml,oidc,token,跨域,身份传播,认证流,红队,s5,s6"
---
# OAuth/SSO 认证流测试（oauth-sso-flow）

> 定位：目标使用 OAuth/SAML/OIDC 第三方登录时，认证流本身可能存在缺陷（redirect_uri 不校验、code 复用、state 缺失、token 泄露在 Referer）——本技能覆盖 OAuth 2.0/OIDC/SAML 三种流的测试点 + 跨域身份传播判定。

## 一、OAuth 2.0 授权码流测试

### 标准流程回顾

```
① 客户端 → 授权服务器 /authorize?client_id=X&redirect_uri=Y&response_type=code&scope=Z
② 用户登录 → 授权服务器返回 ?code=xxx 到 redirect_uri
③ 客户端 → 授权服务器 /token（code + client_secret → access_token）
④ 客户端用 access_token → 资源服务器 /userinfo
```

### 测试点（按流步骤逐一）

| 步骤 | 测试项 | 判据 | severity |
|---|---|---|---|
| ① redirect_uri | 不校验/白名单绕过/子域接管 | 换 redirect_uri 仍返回 code | 高 |
| ① state | 缺失或不校验 | 去 state 参数仍完成流程 | 中 |
| ② code | 复用/过期/暴力 | 同 code 二次 /token 仍成功 | 高 |
| ② client_secret | 硬编码在前端 JS / 空值 | bundle 中 grep client_secret | 高 |
| ③ token | 响应中泄露在 URL fragment / Referer | access_token 出现在 GET 参数 | 高 |
| ③ scope | 提权（请求 admin scope） | 修改 scope=admin 仍授权 | 高 |
| ④ userinfo | 未校验 audience / 接受匿名 token | 无 token 也返回 200 | 高 |

### 操作

```bash
# ① 发现 OAuth 端点（从 JS bundle / HTML 链接中提取）
grep -oP '(authorize|/oauth/|/auth\?|client_id|redirect_uri)[^"]*' /tmp/bundle.js

# ② redirect_uri 绕过测试
# 原始：redirect_uri=https://target/callback
# 测试变体：
#   - 去掉 → redirect_uri=
#   - 换子域 → redirect_uri=https://evil.target/callback
#   - 加路径 → redirect_uri=https://target/callback/../../evil
#   - 换协议 → redirect_uri=http://target/callback

# ③ code 复用测试
# 截获第一次的 code → 立即二次 POST /token 用同一 code
curl -s -X POST "https://auth.example.com/token" \
  -d "grant_type=authorization_code&code=<截获的code>&client_id=X&client_secret=Y" \
  -H "Content-Type: application/x-www-form-urlencoded"

# ④ state 缺失测试
# 移除 state 参数后走完整流程，观察是否仍成功
```

---

## 二、OIDC（OpenID Connect）测试

### 额外测试点（在 OAuth 2.0 基础上）

| 测试项 | 判据 | severity |
|---|---|---|
| id_token | none 算法 / 弱 HMAC 密钥 / 未验签 | 高 |
| nonce | 缺失或不校验 | 中 |
| iss/aud | 不校验 issuer/audience | 中 |
| acr/amr | 步骤认证降级（acr 从 2 降为 1） | 中 |

### 操作

```bash
# id_token 解码（base64 三段）
echo "<id_token>" | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool

# none 算法测试
# 将 header 中的 alg 改为 none，去掉签名段
python3 -c "
import base64,json
header = base64.urlsafe_b64encode(json.dumps({'alg':'none','typ':'JWT'}).encode()).rstrip(b'=')
payload = base64.urlsafe_b64decode(token.split('.')[1])
forged = header.decode()+'.'+payload.decode()+'.'
print(forged)
"

# 用 forged token 调 API → 200 = 漏洞
```

---

## 三、SAML 断言测试

### 测试点

| 测试项 | 判据 | severity |
|---|---|---|
| 签名包装（XSW） | 签名验证通过但使用的是攻击者构造的断言 | 严重 |
| 签名剥离 | 不验签直接读断言内容 | 严重 |
| 受众（Audience） | 不校验 Audience → 断言跨服务重放 | 高 |
| 时间戳 | NotBefore/NotOnOrAfter 过宽 | 中 |
| XXE（SAML XML 解析） | 有外部实体注入 | 严重 |

### 操作

```bash
# SAML Response 解码（base64 + inflate）
echo "<saml_response>" | base64 -d | python3 -c "
import zlib, sys
data = sys.stdin.buffer.read()
try: print(zlib.decompress(data, -15).decode())
except: print(data.decode())
" | head -30

# XSW 攻击思路：将签名节点移到 Extensions 中，插入攻击者构造的断言
# 工具：SAML Raider（Burp 插件）/ SAMLRaider.py
```

---

## 四、跨域身份传播判定

### 问题（ask.dxy.com 实测暴露）

主域 dxy.com 的 `DXY-COM-AUTH-TOKEN` Cookie 对子域 ask.dxy.com **不产生已认证会话**——跨域身份共享设计需显式判定。

### 判定流程

```bash
# ① 列出所有 dxy.com 子域（asset 台账）
# ② 对每个子域，带主域 Cookie 访问
for sub in ask.dxy.com e.dxy.com im.dxy.com; do
  echo -n "$sub → "
  status=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "Cookie: DXY-COM-AUTH-TOKEN=<token>" \
    "https://${sub}/api/user/info" 2>/dev/null)
  echo "HTTP $status"
done

# ③ 判定矩阵
# 200+用户数据 = 跨域身份共享生效
# 302/401 = 该子域独立认证（不共享）
# 200+非用户数据 = Cookie 传递但未消费
```

### 红队利用

| 发现 | 利用路径 |
|---|---|
| 某子域共享主域身份 | 在主域获取身份 → 直接以该身份访问子域带态测试 |
| 某子域独立认证 | 需在该子域单独获取身份（identity-bootstrapping L1-L6） |
| Cookie 域设置为 .dxy.com 但子域不消费 | Cookie 传递存在但未消费 → Cookie 泄露影响扩大（信息泄露） |

---

## 五、串联纪律

```
OAuth/SSO/OIDC 测试发现有效 token/断言
→ record_loot（token 掩码，附类型 oauth/oidc/saml）
→ 用 token 调 /userinfo 或业务 API 获取身份
→ session-state-chain 建会话
→ 转带态测试
```

**串联强制约束**：OAuth 测试发现的 access_token 可能对多个 scope 有效——测试完一个 scope 后尝试其它 scope（scope 枚举），扩大测试面。

---

## 六、红线

- OAuth code/Token 一律掩码登记，不在 notes 中写明文
- SAML Response 解码产物不写入 evidence（可能含真实用户断言）
- redirect_uri 绕过测试需在 ROE 允许范围内（不可指向真实第三方站点）
- state 缺失测试只验证"流程是否完成"，不利用该缺陷做真实 CSRF 攻击
