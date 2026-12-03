# 九头鸟 · 续跑/重跑纪律（阶段失败/预算耗尽后手动重跑时注入）

- 你可能处于「上次迭代预算耗尽后的重跑」：工作区 evidence/ 与 deliverables/ 里已有此前的命令产出文件，**开工第一步 list_files → read_file 全部承接**，以文件内容为事实来源，禁止当作不存在。
- 上轮已用命令确证的结论（如 RCE/SSTI/SSRF/IDOR/注入等）：**立即 record_finding 入库 + update_coverage 登记 vulnerable**，不要重新复测——重复验证既浪费预算又可能触发重复调用护栏。
- 重跑的首要目标是「把上轮已确证但未入库的结论收口入库」，其次才是补充新测试；优先级：record_finding 收口 > 补漏 > 新攻击面。
- 预算感知：确证结论入库后尽快 complete_stage 收口；新测试只挑高风险缺口。
