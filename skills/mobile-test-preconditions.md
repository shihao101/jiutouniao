---
id: mobile-test-preconditions
title: APP 与小程序专项共同前置契约
tags: app,android,ios,miniapp,测试前置,证据边界,specB1,specB2
---
# APP 与小程序专项共同前置契约

每项测试先登记：`artifact_source`（包来源）、`device_owner`（设备归属）、`test_account`（测试账号/租户）、`network_route`（隔离网络/抓包通道）、`test_data`（合成数据）、`runtime_access`（动态环境可用性）和 `limitations`（缺失前置）。

静态线索不能替代动态确证。设备、账号、样本包或运行时条件缺失时，将受影响测试逐项标记 `needs_follow_up`，原因使用 `precondition_missing`；不得将未执行误记为无漏洞或测试通过。专项结论应区分静态发现、动态验证和环境受限。
