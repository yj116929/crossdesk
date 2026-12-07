# CrossDesk 自建账号服务部署与切换

本指南部署独立 Node 账号服务、C++ 信令服务与 Coturn。账号库和信令设备库使用新的空数据存储，不导入旧账号、设备、ID、密码或会话数据。IP 直连继续使用客户端原有本地认证。账号 ID 连接只接受新信令服务和当前账号授权。

## 部署目录和配置

需要 Docker Engine、Docker Compose 插件，以及单独部署的 C++ 信令服务。账号服务构建镜像固定使用 Node.js `22.23.5-bookworm-slim`，依赖按 `package-lock.json` 安装。正式部署时记录构建后镜像 digest，并在备份与升级台账中引用该 digest。Node 账号服务只绑定 `127.0.0.1:8787`。公网只开放 HTTPS 反向代理，内部服务 token 不得发给浏览器。

部署材料保存在仓库外。账号服务目录使用本仓库的 `server/compose.yaml`、`server/compose.smtp.yaml` 和 `server/.env.example`。信令服务目录使用 `crossdesk-server` 仓库中的 `compose.yaml` 与 `.env.example`。不要在源码仓库建立实际密钥文件。

## 全新数据目录和密钥

分别在账号服务与信令服务部署目录复制 `.env.example` 为 `.env`，并将文件权限设为仅部署管理员可读。两个配置中的 `CROSSDESK_INTERNAL_TOKEN_SECRET_FILE` 指向同一份内部服务密钥文件。其余密钥分别生成，不能复用。

```sh
sudo install -d -m 0700 /etc/crossdesk-account/secrets
sudo install -d -m 0700 /etc/crossdesk-server/secrets
sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/crossdesk-server/secrets/internal-token'
sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/crossdesk-account/secrets/challenge-pepper'
sudo sh -c 'umask 077; openssl rand -base64 48 > /etc/crossdesk-account/secrets/refresh-pepper'
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/crossdesk-server/secrets/turn-auth-secret'
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/crossdesk-server/secrets/turn-nonce-secret'
```

将账号服务 `.env` 中的 `CROSSDESK_INTERNAL_TOKEN_SECRET_FILE` 改为内部服务密钥实际路径，并核对信令服务 `.env` 指向同一文件。创建 `CROSSDESK_ICE_SERVERS_CONFIG_FILE` 指向的配置文件。若使用默认 TURN 地址，该文件保留为空。自定义 ICE 列表可写入该 JSON secret 文件，含独立 TURN 凭据的条目也只能放在此文件。其余文件路径按实际部署位置设置。账号服务容器以 UID/GID 1000 运行，挂载的内部 token、challenge pepper、refresh pepper 与 SMTP 配置文件需要对该容器用户只读。可将文件设为 `root:1000`、模式 `0440`。信令服务和 Coturn secret 只对对应容器开放。

首次启动信令服务并生成证书后，将信令根证书复制到账号服务的 `CROSSDESK_SIGNAL_CA_SECRET_FILE` 路径，并设为容器用户可读。Node 账号服务使用该根证书校验信令服务 HTTPS。

账号服务 `.env` 中设置唯一的 `CROSSDESK_ADMIN_EMAIL`。信令服务 `.env` 中填入实际 `EXTERNAL_IP`、`INTERNAL_IP` 和 `COTURN_PUBLIC_HOST`。留空 `COTURN_PUBLIC_HOST` 时使用公网地址。默认 TURN 端口为 `3478`，UDP relay 范围为 `50000`–`60000`。若需自定义 ICE 列表，不得把 per-entry `shared_secret` 写进 `.env`。

账号数据库默认为新命名卷 `crossdesk-account-data-v1`，C++ 数据库使用 `/var/lib/crossdesk/db/selfhost-v1/crossdesk-server.db`。首次切换时确认新卷和该路径均不存在旧数据库。不要通过复制旧文件或挂载旧卷来初始化。旧数据只作为独立回滚备份封存。

将服务镜像固定到已审查的发行版本或内容摘要，并记录镜像引用。不要在正式切换中使用浮动的 `latest` 标签。

## 163 SMTP secret

在部署目录之外创建权限受控的 SMTP JSON secret 文件。文件包含 `host`、`port`、`user` 和 `password` 字段。账号服务只接受主机 `smtp.163.com`、隐式 TLS 端口 `465`，且发件邮箱必须是授权的 `@163.com` 邮箱。可选 `from` 地址必须与 `user` 完全相同。服务从 `user` 地址发件。

将 `CROSSDESK_SMTP_CONFIG_SECRET_FILE` 指向该文件，并将实际测试邮箱的邮箱账号与 SMTP 授权码只录入这个受保护文件。不要将值放进 `.env`、Compose 参数、shell 历史、工单或日志。Docker secret 以只读挂载形式提供给账号服务。邮件发送只用于 staging 测试邮箱。

先验证服务器到 `smtp.163.com:465` 的 TLS 握手，不需要 SMTP 凭据，也不发送邮件：

```sh
cd server
npm run check:smtp163 -- --tls-only
```

部署测试 secret 后，执行完整连接校验。此命令检查 JSON 字段、发件地址匹配、TLS 和 SMTP 认证，不调用发信接口：

```sh
docker compose -f compose.yaml -f compose.smtp.yaml exec crossdesk-account \
  node scripts/check-smtp163.mjs /run/secrets/smtp163.json
```

连接校验不能证明服务器会接受某个发件地址。使用测试邮箱执行注册邮件流程并确认验证码实际到达测试收件箱，完成最后的发件地址与投递验证。

不配置或无法读取 SMTP secret 时，邮箱验证码能力关闭或服务启动失败。配置校验脚本不会输出 mailbox、授权码或底层 SMTP 错误字符串。

## 启动与首次管理员注册

先启动全新的 C++ 信令服务，再启动账号服务。账号服务在监听端口前验证信令服务能力并完成授权 outbox 对账。

```sh
cd /path/to/crossdesk-server-deployment
docker compose config -q
docker compose up -d --no-build
docker compose ps
# 将 /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt 安装到账号服务 CA secret 路径

cd /path/to/crossdesk-account-deployment
docker compose -f compose.yaml -f compose.smtp.yaml config -q
docker compose -f compose.yaml -f compose.smtp.yaml up -d --build
docker compose -f compose.yaml -f compose.smtp.yaml ps
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8787/api/info
```

反向代理将 HTTPS 下的 `/api/*` 路由到 `127.0.0.1:8787`。设置精确的 Web HTTPS Origin 和可信代理 IP。不能信任任意客户端传入的 `X-Forwarded-For`。

新库第一次启动时不会预置账号。管理员用已配置的邮箱从客户端发起注册，输入管理员邮箱收到的一次性验证码和密码后，第一个账号即被标记为管理员。该邮箱不需要预先加入白名单。随后管理员在账号页面把获准注册的测试邮箱添加至白名单，并使用测试邮箱验证注册、登录和找回密码。

先完整测试普通测试邮箱注册、邮箱与密码登录、密码重置和 60 秒验证码冷却，再开放其他用户注册。验证码用途隔离、过期、错误次数、单次消费、SMTP 失败清理、登录密码退避和邮箱枚举保护由自动化测试覆盖。线上测试只使用专用邮箱。

## 验证命令

账号服务自动化测试使用临时数据库和 mock 邮件传输，不连接 SMTP，也不发送邮件。

```sh
cd server
npm ci
npm run check
npm test
```

信令服务授权测试和原有相关回归在 `crossdesk-server` 仓库执行。使用和正式部署相同的 Release 配置构建，然后运行 `account_authorization_test` 与账号授权集成 fixture。自动化覆盖匿名/未绑定/撤销身份拒绝、刷新授权、TURN 双方任一授权和撤销传播。

部署后确认 Node 与 C++ 各自的 `/api/info` 显示预期自建服务能力。核对 `/healthz` 返回成功，账号服务无法访问旧公共端点。验证账号设备目录只列出新注册安装实例。登录普通用户并执行一次 ID 连接。随后分别试用未登录 ID 连接与 IP 直连，预期 ID 入口被拒绝，IP 直连仍按原有本地认证工作。

## 服务重启、备份与恢复

服务重启不轮换内部 token、challenge pepper、refresh pepper 或 TURN secret。重启后执行 `/healthz`、`/api/info` 与测试账号续期检查。确认授权 outbox 在两服务重启后继续对账。

更新 SMTP 文件后重建账号容器并运行无发信 SMTP 检查。更新内部服务 token 时，先同步替换两个服务挂载的同一 secret 文件，再协调重启账号和信令服务。更新 TURN secret 时同时更新信令与 Coturn 挂载，并在同一维护窗口重启两者。challenge pepper 和 refresh pepper 更换会令现有验证码摘要或设备 refresh 凭据失效，安排用户重新验证或登录，并保留旧值到切换完成。

备份前优雅停止账号、信令和 Coturn 容器。账号 SQLite 位于命名卷，信令数据库与证书位于宿主机数据目录。归档应包含账号卷、`${CROSSDESK_DATA_DIR}/db`、`${CROSSDESK_DATA_DIR}/certs` 和部署配置版本。密钥文件通过受控 secret manager 单独加密备份，确保恢复时可取回相同值。

以下命令将账号卷存档到部署目录之外的备份目录。先创建该目录并确认有足够空间。

```sh
docker compose -f /path/to/account/compose.yaml -f /path/to/account/compose.smtp.yaml stop
docker run --rm -v crossdesk-account-data-v1:/data:ro \
  -v /path/to/restricted-backups:/backup alpine:3.21 \
  tar -czf /backup/account-data.tar.gz -C /data .
```

信令服务使用同一停机窗口备份数据库与证书。

```sh
docker compose -f /path/to/signal/compose.yaml stop
sudo tar -czf /path/to/restricted-backups/signal-data.tar.gz \
  -C /var/lib/crossdesk db certs
```

校验备份包可列出文件清单且 SHA-256 摘要记录已写入备份台账，然后重新启动两个 Compose 项目。恢复时先停止全部服务，在空的新卷与新数据目录中恢复归档，再用同一 secret 集和此前记录的镜像引用启动。恢复后检查账号登录刷新、设备绑定、在线授权、TURN 授权和跨服务 outbox。禁止把恢复数据与新写入状态合并。

```sh
sha256sum /path/to/restricted-backups/account-data.tar.gz \
  /path/to/restricted-backups/signal-data.tar.gz
docker compose -f /path/to/account/compose.yaml -f /path/to/account/compose.smtp.yaml up -d
docker compose -f /path/to/signal/compose.yaml up -d
```

staging 恢复时先创建同名空账号卷，恢复账号归档，再恢复信令数据目录。

```sh
docker volume create crossdesk-account-data-v1
docker run --rm -v crossdesk-account-data-v1:/data \
  -v /path/to/restricted-backups:/backup alpine:3.21 \
  sh -ec 'tar -xzf /backup/account-data.tar.gz -C /data'
sudo tar -xzf /path/to/restricted-backups/signal-data.tar.gz \
  -C /var/lib/crossdesk
```

备份恢复演练必须在 staging 完成。检查点包括管理员、白名单、账号设备记录一致，access token 可用 refresh 凭据静默更新，撤销状态仍生效，信令设备目录与账号绑定版本一致。演练成功后记录镜像摘要、数据库 schema、备份摘要、恢复时长和结果。

## 容器升级与回滚

升级前保存已审查的 Compose 文件、环境变量文件、secret 版本引用、容器镜像摘要和一致性备份。先在 staging 使用同一镜像与备份恢复流程完成升级，跑账号服务全套测试、C++ 授权测试和远控/ TURN smoke test。

正式升级时固定新镜像版本并重新创建服务。

```sh
docker compose -f /path/to/signal/compose.yaml pull
docker compose -f /path/to/signal/compose.yaml up -d --no-build --force-recreate
docker compose -f /path/to/account/compose.yaml -f /path/to/account/compose.smtp.yaml up -d --build --force-recreate
```

确认健康检查、认证续期、信令鉴权、设备撤销和 TURN 授权通过后再切换流量。账号服务启动会执行 schema 检查和必要迁移。需要回滚时停止新容器，恢复升级前匹配的账号库、信令库和 secret 版本，再启动旧镜像。不能用旧容器直接打开已经迁移的新数据库。

## 长期断网恢复

阶段 5 自动化测试在数据库关闭重开、独立备份恢复后模拟 45 天断网，并验证原安装实例 refresh 凭据能够签发新的 15 分钟 access token。测试还验证新空库的管理员注册模型和持久账号设备数据。

staging 桌面主机另需执行真实断网演练。让已绑定被控设备离线超过 access token 有效期并重启客户端，再恢复网络。设备应使用本机 OS 安全存储中的 refresh 凭据静默续期，保持 ID 与绑定。验证网络错误、账号服务不可达和 HTTP 5xx 不清除设备凭据。只有服务端确认撤销、账号禁用、显式退出或安全密码重置才要求重新登录。

## 切换步骤

1. 对旧账号服务、旧信令数据库、旧证书与当前部署配置做独立备份，保留只读归档。
2. 生成全新的账号卷和信令数据库路径，确认未挂载旧卷或旧数据目录。
3. 建立 secret 文件，配置唯一管理员邮箱、测试邮箱、163 SMTP、TLS 证书、服务间 URL 和 TURN 地址。
4. 启动新信令服务与账号服务，执行上述 staging 和生产 smoke checks。
5. 将反向代理与客户端自建服务配置切换到新账号 API 和新信令端点。
6. 管理员注册并建立测试账号白名单，普通用户通过受控流程重新注册并绑定新安装实例。
7. 观察认证失败、限流、撤销同步、服务可用性和 TURN 使用。旧服务不再接受新连接。

本流程不提供匿名登录、公共服务兼容、旧数据导入或客户端公共端点回退。切换前已登录旧服务的用户需在新服务完成注册和设备绑定。

## Secret 与日志检查

仓库只保存环境变量模板和 secret 文件路径。部署审查需要确认仓库 diff、Compose 展开配置和应用日志中没有 SMTP 授权码、TURN shared secret、内部服务 token、challenge/refresh pepper、用户密码、验证码、access token 或 refresh token。secret 文件和 SQLite 备份均应纳入访问控制与加密备份策略。
