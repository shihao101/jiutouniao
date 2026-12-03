---
id: "channel-first"
title: "通道先行（Channel-First 通道路由表与升级触发器）"
tags: "通道,出口,代理,升级,快照复放,exit-pool,channel-snapshot,阻断,s1,s4"
---
# 通道先行（v7.9.0 S4，优化方案 §二）

> 实证根因（某 21 目标多银行项目 2026-11 实测）：某银行域族 S2 即确认 TLS EOF（3 次 000、固定耗时 3.09–3.43s），
> 却拖到 S7 才复测——其间 5 个阶段零动作，9/21 目标零覆盖里 8 个是通道原因。v7.9.0 起
> `observed_result=channel_blocked`/`blocked_waf` 首次登记即由引擎建升级卡（channelEscalationCard），
> 本剧本是升级卡的动作清单。

## 一、通道路由表（每目标开工前产出，S1.5）

| 序 | 通道 | 载体 | 适用 |
|---|---|---|---|
| ① | 授权代理（主通道） | 项目代理配置 | 默认 |
| ② | 浏览器通道 | `browser-kit/browser_login.py` + `channel-snapshot.py`（CDP 导出 cookie+UA → curl jar 复放） | JS 挑战型 WAF（CloudWAF 418/瑞数）、代理 TLS EOF 族 |
| ③ | 备用出口 | `tools-extra/exit-pool.py --config exits.json --next`（会话分片按出口隔离） | 主代理出口被上游 reset |
| ④ | 协议变体 | HTTP/1.0、SNI/Host 变体、`--http1.1` 强制 | 中间盒对 TLS 指纹/ALPN 的干扰 |

## 二、升级触发器（引擎自动 + 模型执行）

1. **登记即建卡**：`update_coverage(observed_result=channel_blocked)` 或 `waf_blocked` → 引擎回执附「🪜 通道升级卡」+ 时间线留痕。
2. **动作顺序**：按路由表 ②→③→④ 逐通道重试同一探针（单发、不批量）；每通道结果 update_coverage（count 累计，键不变）。
3. **熔断上报**：同一目标连续 2 个通道失败 → 上报指挥室（request_user_input 或时间线标 L2），**禁止静默挂 needs_follow_up 至 S7**。
4. **WAF 挑战态**：418/瑞数类先 `js-challenge-waf-playbook` 定指纹，再走 ② 快照复放；复放成功把该面从 waf_blocked 翻案为实测结论。
5. **留痕**：每次换通道在 notes 记「通道=②快照复放 命中信号=…」——coverage 单元是跨通道结论的合并键（endpoint×class）。

## 三、与覆盖门的接口

- `channel_blocked` 单元在 coverageGate 里算 blocker 码（该目标该类豁免），但进《s8-解锁项与扩权工单》§③ 通道恢复复测清单——**豁免≠终态，通道修复后必须回测**。
- 多出口会话分片：WAF 会话态不跨出口混用（exit-pool 约定 evidence/exit-<name>/）。
