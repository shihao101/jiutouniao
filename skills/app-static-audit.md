---
id: app-static-audit
title: APP 静态审计手册（jadx/frida）
tags: app,android,静态,frida,specB1
---
# APP 静态审计手册


> 共同前置契约见 `load_skill mobile-test-preconditions`；本技能仅补充平台与技术链路差异。

## 获取与画像
```bash
apktool d app.apk -o out/        # 资源与 manifest
jadx -d jadx-out app.apk         # Java 源码
aapt dump badging app.apk        # 权限、组件、SDK 版本
```
- 识别加固：lib 中 360/腾讯乐固/爱加密特征 so。

## 高危点清单
1. **硬编码密钥**：`grep -rn "AKID\|LTAI\|secret\|api[_-]key" jadx-out/ --include="*.java"`。
2. **加密还原**：AES/DES key 常量、`javax.crypto` 调用点。
3. **WebView**：`setJavaScriptEnabled(true)` + `addJavascriptInterface`、`setAllowFileAccessFromFileURLs(true)`。
4. **导出组件**：manifest 中 `exported=true` 的 Activity/Service/Receiver/Provider；DeepLink scheme。
5. **网络**：`okhttp`/`network_security_config` 配置与证书校验禁用点（TrustManager 空实现）。

## Frida 动态配合
```js
Java.perform(function(){
  var Cipher = Java.use('javax.crypto.Cipher');
  Cipher.doFinal.overload('[B').implementation = function(input){
    var r = this.doFinal(input);
    console.log('[Cipher] ' + this.getAlgorithm() + ' -> ' + bytesToHex(r));
    return r;
  };
});
```

## 纪律
- 静态结论标「待动态验证」；hook 产物仅授权测试用；写操作（支付/下单）先审批。
