# Zpika 独立留言反馈服务

该仓库是一个独立 Go 服务，不依赖 new-api 数据库。它提供：

- 公开留言页 `/` 和可嵌入页面 `/embed`
- 必填邮箱与反馈内容、提交频率限制和蜜罐字段
- Bark 即时通知，标准设备地址使用 UTF-8 JSON 推送
- 所有留言及测试通知固定使用 Bark 分组“留言反馈”，与降智检测分组分开；普通设备地址和 URL 模板均适用
- 公开页可按邮箱查询历史留言并继续回复
- 管理后台 `/admin`，可查看反馈、回复客户并更新处理状态
- AES-256-GCM 加密持久化

## 初始化

复制 `compose.example.yml` 为实际 Compose 配置后，先填写其中的域名：

- `ALLOWED_HOST`：反馈站域名，不含协议
- `PUBLIC_ORIGIN`：反馈站完整 HTTPS Origin
- `EMBED_PARENT_ORIGINS`：允许嵌入该页面的 new-api Origin；多个地址用逗号分隔
- `TRUST_CLOUDFLARE`：仅当服务端口禁止公网直连、请求一定经过可信 Cloudflare/反向代理时设为 `true`

创建服务所需的秘密文件：

```bash
mkdir -p secrets
chmod 700 secrets
umask 077
openssl rand -base64 32 > secrets/encryption-key
openssl rand -base64 32 > secrets/session-key
admin_token="$(openssl rand -base64 32 | tr -d '\n')"
printf '%s' "$admin_token" | sha256sum | cut -d ' ' -f 1 > secrets/admin-token-hash
printf '%s' 'https://api.day.app/你的设备密钥' > secrets/bootstrap-bark-url
printf '管理员口令：%s\n' "$admin_token"
```

镜像以非 root 用户 `10001:10001` 运行。Compose 的本地文件型 secret 会保留宿主机权限，因此部署前还需要让容器组具备只读权限：

```bash
chown root:10001 secrets/encryption-key secrets/session-key secrets/admin-token-hash secrets/bootstrap-bark-url
chmod 640 secrets/encryption-key secrets/session-key secrets/admin-token-hash secrets/bootstrap-bark-url
```

管理员口令只在初始化时显示，应保存到密码管理器。Bark 地址也可以先留空，之后在管理后台配置。

## 构建与发布

推送到 `main` 后，GitHub Actions 会在 GitHub 托管的 Ubuntu runner 上构建并发布以下架构的 GHCR 镜像：

- `linux/amd64`
- `linux/arm64`

镜像地址：

```text
ghcr.io/spacex-3/new-api-zpika-feedback:latest
```

ARM 服务器不得执行 `docker build`、`docker compose build`、Go 或 Node 构建。服务器只拉取并运行 GitHub 已构建的镜像。

## 启动与检查

```bash
docker compose pull
docker compose up -d --no-build
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
```

生产环境应由反向代理提供 HTTPS，并仅将服务端口暴露给本机或内部 Docker 网络。

## 数据保留

反馈和 Bark 配置保存在 `feedback-data` 命名卷中的加密状态文件。服务不会自动删除反馈；容器重建或升级也不会清空该卷。删除 Compose 项目时不要使用 `docker compose down -v`，除非已经备份并确认要永久删除全部反馈。

公开页按邮箱精确匹配历史留言，但不会验证邮箱所有权。该模式适合一般客服反馈，不应要求用户在留言中提交 API 密钥、密码等敏感信息；需要更高隐私等级时，应先接入邮件验证码或登录态再开放历史查询。

## 接入 new-api

在 new-api 系统设置中填写反馈页 URL，例如：

```text
https://feedback.example.com/embed
```

然后开启“向用户显示反馈页面”。管理员不受该开关限制，普通用户只有在开关开启后才会看到侧栏入口。

## 邮件回复提醒

在反馈后台「通知设置」填写 SMTP 主机、端口、加密方式、用户名、发件地址、发件人名称和密码，再启用邮件提醒。支持 SSL/TLS（通常 465）或强制 STARTTLS（通常 587），验证服务器证书，支持自动选择 PLAIN/LOGIN 或指定认证方式。SMTP 仅连接公网地址；不支持明文传输或跳过证书验证。密码不回显，留空保留原值；保存需要再次输入反馈后台管理员口令，并轮换当前管理会话。测试邮件使用已保存配置和指定的测试收件人。

启用后，管理员的新回复会先写入网页记录，再由后台队列发送 HTML 与纯文本邮件。首次答复引用原始问题及此前补充说明；追问答复引用上一条管理员回复之后的客户消息，连续追问合并引用；管理员连续补充答复时沿用最近一轮问题。邮件包含本次答复和公开留言页链接，链接不携带邮箱、令牌或登录凭据。直接回复邮件不会同步到网页。发件域名的 SPF/DKIM/DMARC 应按邮箱服务商指引配置。

每条回复在后台分别显示待发送、发送中、邮件服务器已接受、失败或结果待确认。临时故障最多尝试 3 次，间隔 1 分钟、2 分钟；认证错误及永久拒收不自动重试。SMTP 在 DATA 后返回成功才标记已接受；接受后 QUIT 断开不会重发，提交结果不明或进程在发送期间中断则等待管理员确认后手动补发。补发不会新建网页回复。邮件服务器接受不等于最终投递，退信仍需在邮箱服务商处查看。

邮件设置和队列单独保存在同一数据卷的 `mail-state.enc`，使用外部密钥 AES-256-GCM 加密，权限 0600；密码、邮件正文和 SMTP 原始响应不会写入日志或公共接口。原有 `feedback-state.enc` 格式不变，旧镜像仍可使用；回滚会暂停邮件队列，新版恢复后不会重发已接受的邮件。启用前的历史回复不补发；关闭提醒会暂停待发送队列，关闭期间的新回复不排队。备份时同时保存这两个加密文件及外部密钥。

邮件意图先于网页回复持久化，后台只发送具有已保存管理员回复的任务；任一步失败或重启均不会把未提交回复的邮件发出。无数据库迁移、无 new-api 依赖。SMTP 凭据只在生产后台或受保护的部署流程中配置，不得放入仓库、Compose 明文、镜像或构建参数。

安全实现参考 OWASP Authentication（敏感设置再认证）、Session Management（Origin/CSRF、会话轮换）和 Secrets Management（外部密钥、加密持久化、日志脱敏）Cheat Sheets。验证覆盖两种 TLS 模式、证书拒绝、LOGIN、提交结果不明、临时故障重试上限、重启恢复、当前轮问题、旧记录兼容及管理接口权限。
