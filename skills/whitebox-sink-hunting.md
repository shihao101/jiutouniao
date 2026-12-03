---
id: whitebox-sink-hunting
title: 白盒危险 sink 双链路审计（规则初筛 + 语义确认）
tags: whitebox,sink,sca,taint,源码,白盒,specW
---

# 白盒危险 sink 双链路审计

## 定位
specW W4 主手册：规则初筛产生**线索**，语义确认产生**漏洞**——两链路缺一不可；规则命中≠漏洞。

## 双链路纪律
1. **规则初筛**（线索层）：按技术栈选 grep/semgrep 规则组——SQL 拼接（字符串拼接 executeQuery）、命令执行（Runtime.exec/ProcessBuilder/os.system/shell_exec）、反序列化（ObjectInputStream/readObject/unserialize/pickle.loads）、文件读写上传（FileInputStream + 路径参数/MultipartFile/文件名未净化）、XXE（XMLParser 禁用外部实体缺失）、SSTI（模板 render 用户输入）、表达式注入（OGNL/SpEL/EL evaluate）、SSRF（URL 对象用户可控）。命中记录 `文件:行号 + 规则名`，宁多勿漏。
2. **语义确认**（结论层）：逐条回读调用链——① 参数是否用户可控（source 向上追溯 controller/handler 入口）；② 中间是否有净化/白名单（escape/参数化/权限门）；③ 可达路径是否在生产代码（排除 test/example/dead code）。**三要素齐 → record_finding（附 文件:行号+数据流路径+确认依据）；缺任一 → 记线索进交付物，不下结论。**
3. **输出**：sink 清单表（类|位置|数据流|净化情况|结论三态）+ 每条 finding 引用行号；凑链衔接 capability-primitive-search（sink=EXEC/WRITE 原语）。

## 误报排除（常见）
- 框架自带参数化封装（MyBatis #{}、ORM query builder）非拼接。
- 常量路径/白名单硬编码的文件操作非任意读写。
- 内部管理端 + 网关层强鉴权的 sink 降级为"需结合部署确认"。

## cslim 辅助工具（v8.3.4 ContextSlim 集成）

- **大文件骨架定位**：`cslim compress --mode skeleton --input <源码文件>` 提取 class/def/安全注解符号骨架（@PreAuthorize/@csrf_exempt 等高亮）——先骨架后精读，避免 read_file 多轮往返烧 token；
- **危险函数上下文精读**：`cslim slice <文件> --symbols <函数名> --no-imports` 一次提取目标函数完整段（含上下文行数）；
- **语义压缩**：`cslim compress --mode sast --input semgrep.json`（SAST 结果→紧凑元组）；`--mode sqlmap`（SQLMap 输出去噪）；`--mode grep`（按文件分组）；
- **全部原始输出落 .tool-output/ 证据保全**（cslim run/compress 自动落盘）。

## 红线
真实凭据只掩码登记（record_loot）；客户源码/产物零公网分发；第三方组件只出报告。
