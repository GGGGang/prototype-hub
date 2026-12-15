# 部署指南

## Docker Compose

在项目根目录复制配置示例：

```bash
cp .env.example .env
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

编辑 `.env`，为 `HUB_ADMIN_PASSWORD` 设置强密码，并将生成的随机值填入 `HUB_SECRET_KEY`。启动服务：

```bash
docker compose up -d --build
```

管理后台默认监听宿主机的 `127.0.0.1:8800`。SQLite、上传文件和标注快照存放在 `hub-data` 命名卷。升级前暂停服务并备份整个数据卷，另行备份 `.env`。升级时使用同一个 Compose 项目和数据卷。

如果需要离线部署，可在有网络的机器上构建目标架构的镜像，再用 `docker save` 和 `docker load` 转移：

```bash
docker build --platform linux/amd64 -t prototype-hub:local .
docker save -o prototype-hub.tar prototype-hub:local
# 在目标机器导入
docker load -i prototype-hub.tar
```

在目标机器使用该镜像时，为 Compose 服务配置 `image: prototype-hub:local` 并移除该服务的 `build` 段，然后使用 `docker compose up -d --pull never`。更新时继续挂载原数据卷，并保留原签名密钥。

## HTTPS 和反向代理

通过 HTTPS 反向代理提供外部访问，反向代理上游指向本机服务端口。设置 `HUB_COOKIE_SECURE=1`，并通过外部域名登录后台以生成可访问的分享链接。反代覆盖 `X-Forwarded-For` 并且服务仅接受该代理流量时，可开启 `HUB_TRUST_PROXY=1`。

如果使用 frp，复制 [frpc.toml.example](../frpc.toml.example) 并填写服务器地址和认证令牌。在 frps 设置 `proxyBindAddr = "127.0.0.1"`，将 HTTPS 代理的上游指向 frps 本机的代理端口，示例端口为 `18800`。

平台会托管含 JavaScript 的原型。只向受信任成员开放上传权限。开放外部访问前，在「账号与设置」更换系统预置的成员初始密码；为成员创建或重置账号时，优先分配独立的临时密码。

## 邮件

在后台配置并启用 SMTP，发送测试邮件，然后到收件箱确认投递。验证码有效期为 10 分钟，每封最多尝试 5 次，验证成功后即失效。

- **邮箱验证码登录**每次需要输入账号绑定的邮箱和新验证码。
- **账号密码登录**在已启用 SMTP 且账号绑定有效邮箱时，每次还需要输入新验证码。未启用 SMTP 或账号未绑定有效邮箱时，仍可用账号密码登录。

## 配置项

| 变量 | 用途 |
| --- | --- |
| `HUB_ADMIN_PASSWORD` | 首次创建管理员时使用的密码 |
| `HUB_SECRET_KEY` | 签名密钥。本地直接运行时若省略，会写入数据目录 |
| `HUB_DATA_DIR` | 直接运行时可指定数据目录。容器内为 `/app/data` |
| `HUB_HOST`、`HUB_PORT` | 直接运行时指定监听地址和端口。Compose 中 `HUB_PORT` 用于宿主机端口映射 |
| `HUB_COOKIE_SECURE` | 设为 `1` 时要求通过 HTTPS 发送会话 Cookie |
| `HUB_TRUST_PROXY` | 设为 `1` 时信任反向代理提供的客户端地址 |
