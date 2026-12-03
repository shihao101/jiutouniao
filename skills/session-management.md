---
id: session-management
title: 会话管理（活性检测 / 自动续期 / 多角色并行 / 降级检测——带态测试中保持身份）
tags: "会话,session,ttl,续期,多角色,降级,活性检测,cookie,jwt,带态,s5,s6"
---
# 会话管理（session-management）

> 定位：session-state-chain 解决"会话怎么建立"，session-lifecycle 测"会话怎么死"（缺陷），**本技能解决"测试过程中怎么保持身份不丢"**——带态测试的核心风险是会话过期后后续测试静默降级为匿名。

## 一、会话活性检测

### 问题

带态测试中会话过期后，后续 API 调用静默返回匿名响应（200 + 登录页 HTML 或空用户数据）——测试结论被无声降级为 S0 而智能体不自知。

### 检测方法

```bash
# 差分检测：已知认证态下某 API 返回用户数据 → 重新调确认
curl -s -H "Cookie: $SESSION_COOKIE" "https://target/api/user/info" | \
  grep -q '"user_id"' && echo "ACTIVE" || echo "EXPIRED"

# TTL 计算：从登录响应 Set-Cookie 中提取过期时间
curl -s -v "https://target/api/user/info" 2>&1 | grep -i 'set-cookie.*expires'

# 心跳探针：长测试每 10 轮调一次轻量认证 API
HEARTBEAT_URL="https://target/api/user/info"
curl -s -H "Cookie: $SESSION_COOKIE" "$HEARTBEAT_URL" | \
  python3 -c "import sys,json; d=json.load(sys.stdin); print('ACTIVE' if d.get('user_id') else 'EXPIRED')"
```

### 智能体纪律

- 带态测试每 **10 轮**做一次活性检测（调认证 API 确认仍返回用户数据）
- 检测到 EXPIRED → 立即暂停 → 先续期（第二节）→ 续期失败标记 needs_follow_up
- **禁止**在会话过期后继续跑剩余测试项（结果全部无效）

---

## 二、会话续期

| 方法 | 操作 | 前置 |
|---|---|---|
| Refresh Token | POST /api/token/refresh {"refresh_token": ...} | 登录响应中返回了 refresh_token |
| API 重登 | POST /api/login {"username": ..., "password": ...} | 有明文凭据（store_credential 库中有） |
| browser_auth | load_skill browser-auth → 浏览器/CLI 接管 | API 重登不可用（加密协议/验证码） |

### 续期纪律

- 续期后必须重验活性（调认证 API 确认返回用户数据）
- 续期次数上限 **3 次**——3 次后续期失败标记 needs_follow_up
- 每次续期 record_timeline 留痕

---

## 三、多角色并行会话管理

### 问题

IDOR/越权测试需要 ≥2 个不同权限角色的会话并行——但智能体默认只维护一个 Cookie/Session。

### 管理方案

```bash
# 每个角色独立 Cookie 变量（bash 环境）
ROLE_A_COOKIE="Cookie_A_value"  # admin
ROLE_B_COOKIE="Cookie_B_value"  # user
ROLE_C_COOKIE="Cookie_C_value"  # victim

# 差分测试模板
for ROLE in A B C; do
  eval "COOKIE=\$ROLE_${ROLE}_COOKIE"
  curl -s -H "Cookie: $COOKIE" "https://target/api/resource/<id>" -o "/tmp/resp_$ROLE.json"
done
diff /tmp/resp_A.json /tmp/resp_B.json  # 差异 = 门控正常 / 相同 = BFLA 候选
```

### 多角色获取路径

| 来源 | 方法 |
|---|---|
| 客户提供 | request_credential → 多组凭据入库 |
| 注册面 | L1 注册两个不同角色账号 |
| SQLi | L9 提取多用户凭据 → 分别登录 |
| JWT 构造 | L5 构造不同 role 的 JWT |
| 用户提供 Cookie | 用户给多个 Cookie（不同角色） |

### 纪律

- 每个角色的 Cookie **互不混用**（admin Cookie 不用于 user 角色测试项）
- 差分后清理临时文件防混淆
- 差分结果三态：EQUAL-200 = BFLA / DIFF = 正常门控 / BLOCKED = WAF

---

## 四、身份降级检测

### 问题

某些操作（修改密码/登出其它设备/权限变更）会使旧会话失效——但智能体不主动触发这些操作，检测不到降级。

### 检测方法

```bash
# 关键操作前后做会话活性对比
curl -s -H "Cookie: $SESSION_COOKIE" "https://target/api/user/info" | \
  grep -q '"user_id"' && echo "STILL_ACTIVE" || echo "DOWNGRADED"
```

### 红队视角

| 发现 | 利用 |
|---|---|
| 修改密码后旧 Cookie 仍有效 | 会话管理缺陷（截获即长期重放） |
| 登出其它设备 API 可枚举 session_id | 拒绝服务 |
| 权限变更后 JWT 未重签 | 旧 JWT 仍是 admin → 提权持久化 |

---

## 五、SPA 目标会话特殊处理

结合 spa-auth-detection 技能：SPA 目标的会话 Token 可能存储在 localStorage/sessionStorage 而非 Cookie——

```bash
# 检查方式：从 JS bundle 中提取 token 存储模式
grep -oP '(localStorage|sessionStorage)\.(get|set)Item\([^)]*\)' /tmp/bundle.js

# 提取 token 后放入请求头
curl -s -H "Authorization: Bearer <token_from_localStorage>" "https://target/api/user/info"
```

---

## 六、串联

```
session-state-chain 建会话
→ 本技能：活性检测（每 10 轮）→ 续期（≤3 次）→ 多角色管理 → 降级检测
→ 测试完毕 → shell_close 清理 → session-state-chain 关闭
```

---

## 七、红线

- 多角色 Cookie 互不混用
- 会话续期只在本项目 scope 内
- 降级检测发现的缺陷照常 record_finding
- 心跳/续期用与测试相同的 UA（防 UA 变更触发风控踢出）
- Cookie/JWT 一律掩码登记（record_loot），不写明文
