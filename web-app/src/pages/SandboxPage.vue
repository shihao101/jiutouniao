<template>
  <div class="page">
    <div class="pagehead"><h2>沙箱中心</h2><span class="sub">SBX-01..07 隔离执行投影（Docker 容器级 / Local 进程级，fail-closed）</span></div>
    <div class="card">
      <div class="sec-title">沙箱隔离控制矩阵（已投产配置）</div>
      <table class="grid">
        <thead><tr><th>编号</th><th>控制项</th><th>当前策略</th></tr></thead>
        <tbody>
          <tr v-for="c in controls" :key="c.id">
            <td><b>{{ c.id }}</b></td>
            <td>{{ c.name }}</td>
            <td :style="{color: 'var(--green)'}">{{ c.policy }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="card pending">
      <div class="sec-title" style="color:var(--gold)">沙箱运行实例 · 待接入</div>
      <p style="color:var(--muted);font-size:12.5px;margin:4px 0">
        DockerSandboxRunner/LocalSandboxRunner 已投产（v9.9.1：任务级容器隔离 + 非 root + 只读根 + pids/mem 上限）；
        沙箱实例生命周期只读接口尚未开放，本区块标记为待接入（方案 §53：不得伪造业务完成状态）。
        接口就绪后此处展示实例列表（容器 ID/任务/网络模式/资源占用/销毁时间）。
      </p>
    </div>
  </div>
</template>
<script setup>
// v10.0.0（方案 01-WEB-UI-V1.0 §4）：沙箱中心——控制矩阵展示（与 v960_docker_sandbox.go
// 注入的 docker run 参数一一对应）；实例生命周期接口开放后替换。
const controls = [
  { id: 'SBX-01', name: '文件系统隔离', policy: '仅挂载任务工作目录 /work；宿主敏感路径不可见' },
  { id: 'SBX-02', name: '数据隔离', policy: '跨项目数据不可见；根文件系统只读 + /tmp 独立 tmpfs' },
  { id: 'SBX-03', name: '权限裁剪', policy: 'cap-drop ALL + no-new-privileges + 非 root（uid 1000）' },
  { id: 'SBX-04', name: '执行时限', policy: '120s 硬上限，超时强制销毁容器' },
  { id: 'SBX-05', name: '资源上限', policy: 'pids-limit 128 / memory 256m' },
  { id: 'SBX-06', name: '网络隔离', policy: '默认 network=none（fail-closed）；受控放通需显式配置' },
  { id: 'SBX-07', name: '自检', policy: 'docker 不可用时 fail-closed 拒绝创建任务环境' },
]
</script>

<style scoped>
.grid{width:100%;font-size:12.5px;border-collapse:collapse}
.grid th{text-align:left;color:var(--muted);font-weight:500;padding:5px 8px;border-bottom:1px solid var(--border)}
.grid td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.sec-title{font-weight:600;font-size:13px;margin-bottom:10px}
.card{margin-bottom:12px}
.card.pending{border-style:dashed}
</style>
