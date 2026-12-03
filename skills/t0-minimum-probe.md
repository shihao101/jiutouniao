---
id: "t0-minimum-probe"
title: "T0 每目标最低覆盖门槛（MCG 最小探针层——多目标项目收口硬门）"
tags: "覆盖,最小探针,多目标,t0,mcg,门,预算,轮转,s4"
---
# T0 每目标最低覆盖门槛（v7.9.0 G2，优化方案 §一/§二）

> 实证根因（某 21 目标多银行项目 2026-11 实测）：覆盖最大的目标一家归因 25 个漏洞单元而 6 个可达目标 ≤2 单元，CSRF/CORS/
> 点击劫持/开放重定向四类 0 单元——loop-core #8 目标级轮转只有 prompt 约束，v7.9.0 起引擎
> coverageGate 在 s4/s8 收口确定性校验「每个 in-scope 目标 × 每个 T0 类 = 有单元 或 blocker 码」，
> 不满足拒绝收口并输出缺口矩阵。本剧本是缺口矩阵的修补手册。

## 一、T0 清单（每目标 ≤20 发，production_safe 全兼容）

| # | 类（coverageGate 键） | 动作 | 判据要点 |
|---|---|---|---|
| 1 | 敏感文件/备份泄露 | `/.env` `/wp-content/debug.log` `/.git/config` `wp-config.php.bak/~` `/error_log` + 2 个随机名阴性对照 [CTL] | 200+真实内容才算命中；403/418=waf_blocked（未测≠安全→channel-first）；404 须与 CTL 同形 |
| 2 | 注入探针 | 每个可达端点选 1 个参数：单发 布尔对 `' AND 1=1-- / ' AND 1=2--` + 报错 `'`（同参同键，单变量差分） | 差分成立→sqli-deep；同形→no_issue(depth≥D1)；只发无效参数 |
| 3 | 反射XSS探针 | /search 类参数 one-shot：`jt28xq<img src=x onerror=alert(1)>`（随机标记） | 回显未编码=命中；WAF 拦截=waf_blocked |
| 4 | 未授权/CMS管理面 | WP→`/wp-json/wp/v2/users`+`/xmlrpc.php`+`plugins/*/readme.txt`；Drupal→`/jsonapi`+`/user/login`；Spring→`/actuator`；GraphQL→introspection | 门控判定走 authz-diff 同族判据；每次有 OPTIONS/POST 基线对照 |
| 5 | CORS | 带 `Origin: https://jt28 evil.example` 的 GET | ACAO 反射任意 Origin 且 ACAC=true=命中；否则 no_issue |
| 6 | CSRF | 对 1 个状态变更表单：无 token + Set-Cookie 无 SameSite | 两判据齐=疑似；只读站 no_issue |
| 7 | 点击劫持 | GET 主页看 X-Frame-Options/CSP frame-ancestors | 均缺失=疑似（配置类） |
| 8 | 开放重定向 | 1 个跳转参数带 `?next=//jt28-rnd.example` | 30x Location 反射=命中；同形 404/固定页=no_issue |

## 二、执行纪律

1. **目标级轮转先于类级深化**（loop-core #8）：全部目标 T0 过完一轮，才允许按信号强度深化。
2. **每发登记 update_coverage**：vuln_class 用与 coverageGate 键一致的命名（信息泄露（配置/备份/源码泄露）/注入/XSS（反射）/CORS/CSRF/点击劫持/开放重定向…）；多目标条目必传 `targets` 数组。
3. **blocker 码代替静默跳过**：通道断→`observed_result=channel_blocked`（引擎自动建换通道升级卡）；ROE 禁止→notes `reason=roe_blocked`；目标无效→`status=skipped + reason=invalid_target`。禁止「没测也不留痕」。
4. **限速**：与标准档内置扫描纪律对齐（≤1.5 req/s）；批量写成单脚本落盘执行（宪法熔断纪律）。
5. **阴性对照**：每目标至少 1 条随机名 [CTL] 路径——404 阴性对照是「同形≠存在」判据的机械支撑。

## 三、与引擎门的接口

- 缺口矩阵行格式：`目标 × 类`——按行补测后 update_coverage 引用目标串（或在 targets 数组里带目标）。
- 收口前自查：`update_coverage` 后等引擎回执；收口被 coverageGate 拦截时按缺口矩阵逐行修补。
- 全零命中目标（覆盖语料完全不含目标串）：先按 targetCoverageRecon 提示补「目标-实例映射」再跑本剧本。
