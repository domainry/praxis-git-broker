# praxis-git-broker

`praxis-git-broker` 是 Praxis Runtime 访问 Git 仓库的可信数据面。用户 Runtime 只提交自己的 DPoP Runtime Principal、Workspace、Repository Binding Revision 和 Git Smart HTTP 请求；Broker 向 Control 复核当前 Tenant/User/Runtime/Workspace/Repository 绑定，向 Secret 使用精确授权的连接凭据，并只在可信服务端注入上游认证。

固定边界：

- Runtime、Node、Workspace Policy 和 `.git/config` 都不能得到上游 Git Token、Secret ID、Grant ID、Connection ID、上游 Origin 或平台 Service Token。
- Tenant/User/Runtime 只来自已验证 Runtime Principal；请求中的 Workspace/Repository 只是待核验提议。
- Control 是 Repository Binding 与 Connection Revision 的唯一事实源；Secret 独立向 Control 复核相同资源上下文。
- Broker 只代理 Git Smart HTTP 的 `info/refs`、`git-upload-pack` 和 `git-receive-pack`，不提供通用 HTTP/CONNECT 代理。
- 上游目标只能来自 Control；DNS 结果固定到本次请求，并拒绝 Loopback、Link-local、Metadata、CGNAT、Multicast 和未显式允许的私网地址。
- 错误、日志、指标、Trace 和响应不包含 Runtime Token、DPoP Proof、Git Credential、上游 Authorization 或 Provider 原始错误正文。

当前处于阶段 A 源码建设期；测试源码会随实现补齐，但统一留到阶段 B 执行。

