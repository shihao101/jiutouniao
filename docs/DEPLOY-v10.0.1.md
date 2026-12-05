# 九头鸟 v10.0.1 部署与使用说明

## 一、干净源码构建部署（推荐流程）

```bash
# 1. 解压部署包（或 git checkout v10.0.1）
# 2. 前端依赖与构建（make pack 会自动执行；单独部署请先执行）
make web

# 3. 配置：复制模板并填写
cp config.example.json config.json
#   必填：llm.api_key（模型密钥）、admin_password 或环境变量 ADMIN_PASSWORD
#   可选：auth_token（API 直连令牌；脚本/CI 用）

# 4. 启动
bash scripts/deploy.sh          # Docker 部署（守卫检查 + 就绪检查）
# 或开发模式：
make run
```

## 二、沙箱隔离（生产模式）

标准部署默认 engine.sandbox_required=false（开发口径——命令在主容器内执行）。
生产隔离需三步：

1. config.json 设 "sandbox_required": true
2. Dockerfile 已内置 docker-cli；容器内需要可用的 Docker Daemon，二选一：
   - 挂载宿主 socket（近似宿主 root 权限，安全边界自担）：
     docker-compose.yml volumes 加 - /var/run/docker.sock:/var/run/docker.sock
   - 远程 Daemon：环境变量 DOCKER_HOST=tcp://<host>:2375（TLS 强烈建议）
3. 沙箱不可用时 fail-closed：项目启动被拒（SBX-07）、执行入口返回 SANDBOX_FAIL_CLOSED。
   沙箱是否生效请看「沙箱中心」页：sandbox_required / 执行器已装配 / Docker Daemon 可用
   三层状态如实区分，异步任务实例（running→finished/failed/cancelled）为真实生命周期投影。

## 三、安全默认（v10.0.1 变更）

- Web 端口默认仅绑定 127.0.0.1；远程访问显式设 JT_WEB_BIND=0.0.0.0 并前置 TLS/强认证。
- 运行时底座默认摘要锁定（vxcontrol/kali-linux@sha256:7f80…），latest 不再静默覆盖。
- 非 root（uid 1000）运行；install_tool 走统一沙箱执行入口，权限不足时如实报错不假装成功。

## 四、CI 与验收

- .github/workflows/ci.yml：敏感扫描 / Go build+vet+全量测试（SBX 容器级用
  Dockerfile.sandbox-test 构建的专用镜像，缺失即 FAIL）/ 前端构建+体积预算+更新记录同源 /
  Docker 构建 / UI E2E（console 错误必须 0）/ release 触发部署包上传。
- 本地验收：go test ./... -race、make ui-check、bash scripts/verify_package.sh dist/*.zip
