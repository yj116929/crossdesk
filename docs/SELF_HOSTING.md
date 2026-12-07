# 自建服务

CrossDesk 的 ID 信令和主机设备目录由 C++ [CrossDesk Server](https://github.com/yj116929/crossdesk-server) 提供。邮箱账号、白名单、客户端安装实例和 TURN 授权由本项目的 Node `server/` 提供。客户端不再连接 CrossDesk 公共信令服务，也没有公共服务切换或自动回退。IP 直连沿用本机认证，不访问账号服务。

## 部署

先按 [CrossDesk Server 部署文档](https://github.com/yj116929/crossdesk-server) 安装 C++ 服务和 Coturn。新项目使用全新空设备数据库，Compose 默认路径为 `/var/lib/crossdesk/db/selfhost-v1/crossdesk-server.db`。不要把旧信令数据库复制到该路径。

生成独立随机密钥，并将同一 `CROSSDESK_INTERNAL_TOKEN` 配置到 C++ 和账号服务。账号服务还需要配置唯一 `CROSSDESK_ADMIN_EMAIL`、至少 32 字符的 `CROSSDESK_CHALLENGE_PEPPER`、新的账号数据库目录、信令 HTTPS 地址及其 CA 根证书。账号服务的完整变量和 Compose 用法见 [部署说明](../server/server-deployment.md)。

账号服务默认只监听 `127.0.0.1:8787`。用 HTTPS 反向代理将客户端的 `/api/*` 路由到该服务。C++ 信令端口提供 HTTPS `GET /api/info`，确认服务身份、版本和账号授权能力。账号服务启动前会检查这些能力，运行中服务不可用时设备目录与授权同步失败关闭。

SMTP 163 凭据尚未配置时账号服务报告 `emailAuth=false`，邮箱注册与密码找回不可用。密码登录只验证邮箱和密码，不依赖 SMTP。待邮箱准备好后按部署文档挂载只读 SMTP 配置文件。

## 客户端配置

- 桌面端在“设置 → 自建服务器”填写服务器地址和信令端口。未配置时 ID 连接停止，IP 直连继续可用。
- Android、iOS 和 HarmonyOS 在“设置 → 自建服务器”填写服务器地址与端口。应用拒绝 `api.crossdesk.cn` 公共信令地址。
- CLI 必须传入 `--server`，MCP 配置文件必须指定 `server` 和 `port`。旧 MCP 配置版本会从新配置视图中丢弃，不会迁入旧设备记录。
- Web Client 是独立静态项目。部署 `crossdesk-web-client` 时，在脚本运行前同时设置 `window.CROSSDESK_CONFIG.signalingUrl` 和 `serviceInfoUrl`。页面先读取 HTTPS `/api/info`，不兼容或不可达时不建立 WebSocket。

信令地址使用主机名或 IP 与端口。桌面、移动端和 Web 浏览器都必须信任信令 TLS 证书。使用自签证书时只导入你自己部署的 CA 根证书，不要关闭证书校验。

## 验证服务能力

```sh
curl --cacert /path/to/crossdesk-server-ca.crt https://signal.example.net:9099/api/info
curl -fsS https://account.example.net/api/info
```

C++ 响应需包含 `service=crossdesk-signal-server`、`api_version=1`、`device-key-login-v1`、`account-host-links-v1`、`account-turn-access-v1` 和 `same-account-passwordless-join-v1`。账号服务响应需包含 `service=crossdesk-account-service`、`apiVersion=3` 和 `password-login-v1`。公共服务端点、缺失端点、TLS 错误或能力不匹配都会阻止 ID 信令连接。IP 直连不受这些账号和信令检查影响。
# 服务入口域名与证书

建议将账号 API 与 WebSocket 信令统一放在单一 HTTPS 子域名下，例如
`remote.pigperch.top`，并在 DNS 中建立指向服务器公网 IPv4 的 A 记录。Nginx
对外监听 80/443，`/.well-known/acme-challenge/` 映射到 Certbot webroot，
其余 HTTP 请求重定向到 HTTPS。账号 API 代理到仅监听 loopback 的账号服务，
WebSocket 信令代理到本机 C++ 服务，同时保留 Upgrade、长连接超时和 Host
头。公网 443 应使用包含该子域名的公开信任证书。

若已有主站证书，先检查它的 Subject Alternative Name 是否包含服务子域名。
不包含时使用独立证书 lineage，避免覆盖主站的站点配置。Certbot 的现有续期
timer 可以继续管理 webroot 证书。部署钩子只在服务证书 lineage 更新时，将
匹配的一组私钥和完整证书链原子替换到信令服务与 Coturn 所用证书目录，再
重启需要重新载入证书的容器并测试、平滑重载 Nginx。执行 staging dry-run
时显式启用 deploy hooks，验证实际续期路径。证书私钥只放在服务器受限目录
并以只读容器挂载提供。

`COTURN_PUBLIC_HOST` 与客户端默认信令主机使用同一个服务域名。账号服务调用
信令服务的 URL 应使用可通过服务器内部 DNS/hosts 解析的证书域名，且信令服务
证书必须包含该域名。明确配置反向代理的可信 IP 范围，禁止信任任意客户端
提供的 `X-Forwarded-For`。A 记录和服务端口可达性应在申请证书前实际验证。
