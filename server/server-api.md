# CrossDesk 账号服务 API

本服务只拥有邮箱账号、登录会话、客户端安装实例、注册白名单与 TURN 授权。可被远控主机的 ID、在线状态、远控会话与 TURN 凭证由 `crossdesk-server` 独占。

账号 API 使用 HTTPS 和 JSON。受保护响应设置 `Cache-Control: no-store`。请求体上限为 16 KiB，服务间主机授权消息上限为 4 KiB。Bearer access token 有效 15 分钟。每次登录另发一个独立 refresh token，服务端只保存其 HMAC 摘要，并在续期时轮换。一次轮换允许 30 秒幂等重试，避免并发续期或响应丢失导致设备凭据失步。设备凭据不因 access token 到期、断网或服务重启自动撤销，只在退出、设备撤销、密码重置或账号禁用时撤销。主机侧长期身份仍由 C++ 设备密钥承担。

## 服务能力

`GET /api/info` 公开返回 `service=crossdesk-account-service`、`apiVersion=3`、注册/找回密码验证码能力、邮箱密码登录能力、短效令牌与设备续期能力、客户端安装实例和 C++ 主机目录权威来源。它不泄露管理员邮箱、白名单、邮件服务或 TURN 密钥。

`GET https://<signal-host>:<signal-port>/api/info` 由 C++ 信令服务提供，返回 `service=crossdesk-signal-server`、`api_version=1` 和信令服务能力。账号服务只接受包含 `device-key-login-v1`、`account-host-links-v1`、`account-installations-v1`、`account-assertions-v1`、`account-turn-access-v1` 和 `same-account-passwordless-join-v1` 的信令端点。公共或旧版端点缺少这些能力时，账号服务拒绝启动或健康检查失败。

## 邮箱认证

| 方法与路径 | 用途 |
| --- | --- |
| `POST /api/auth/register/start` | 请求注册验证码。只接受服务端配置的管理员邮箱或白名单邮箱。 |
| `POST /api/auth/register/verify` | 提交挑战、验证码与密码，创建账号并创建登录会话。 |
| `POST /api/auth/password-login` | 验证邮箱和密码并直接创建登录会话。 |
| `POST /api/auth/password-reset/start` | 请求密码找回码。注册和未注册邮箱返回相同响应结构。 |
| `POST /api/auth/password-reset/complete` | 验证找回码并设置新密码，撤销账号会话和已绑定设备。 |

注册与密码重置验证码用途彼此隔离，5 分钟到期、最多验证 5 次、验证成功后单次消费。验证码仅以 HMAC 派生值持久化。两种验证码请求共用同一邮箱的持久化 60 秒冷却。SMTP 失败时删除不可用 challenge，失败请求仍占用这 60 秒冷却。密码登录使用服务端密码失败退避，不发送邮箱验证码。

密码由 Argon2id v19 哈希，内存 19 MiB、2 轮、并行度 1、输出 32 字节。密码最少 10 个字符，最多 240 字节。

原生客户端注册或密码登录响应包含 `user`、15 分钟 `accessToken`、`expiresAt`、一次性返回的 `refreshToken` 和 `requiresInstallationBinding`。refresh token 应保存在系统安全存储中，不能写入日志或响应记录。

浏览器请求必须带有配置在 `CROSSDESK_WEB_ORIGINS` 中的精确 HTTPS `Origin`。注册、登录和 refresh 响应以 `__Host-crossdesk_refresh` Cookie 设置 refresh token，属性为 `Secure`、`HttpOnly`、`SameSite=None`、`Path=/`，并从 JSON 响应中省略 refresh token。浏览器 refresh 请求使用 `credentials: include`，access token 只保存在内存。浏览器 logout 清空该 Cookie。账号 API 只对精确允许的 Origin 返回带凭据 CORS 响应，禁止通配来源。推荐同源反向代理部署。

`POST /api/auth/refresh` 对原生客户端接收 `{ "refreshToken": "…" }`，成功后返回新的 access token 和轮换后的 refresh token。浏览器请求从安全 Cookie 读取 refresh token，并在 Cookie 中返回轮换值。刷新令牌只适用于账号 API。C++ 被控主机的长期信令重连继续使用其 Ed25519 设备密钥，不能依赖账号 API token 有效期。

`POST /api/auth/signal-assertion` 为已绑定的安装实例签发有效 120 秒、单次使用的信令断言。断言包含账号、安装实例、公钥指纹和安装授权版本，仅在 MiniRTC Ed25519 challenge/login 中使用。

## 客户端安装实例和设备目录

| 方法与路径 | 用途 |
| --- | --- |
| `POST /api/devices/challenge` | 为当前账号申请安装实例 ID 与一次性随机数，返回包含账号、安装 ID、客户端类型、平台、名称与公钥的签名 transcript。 |
| `POST /api/devices/complete` | 验证 Ed25519 安装私钥签名后创建安装实例，并将当前会话关联到安装实例。 |
| `POST /api/devices/{installationId}/host-links` | 仅允许绑定到该安装实例的账号会话提交 `hostDeviceId`。账号 ID 和公钥指纹由服务端从会话及安装记录取得，C++ 服务再验证主机设备公钥并确认关联。 |
| `GET /api/devices` | 汇总本人安装实例及 C++ 服务返回的关联主机摘要。 |
| `GET /api/devices/events?afterEventId=0&limit=100` | 按账号读取持久设备授权版本事件，用于其他已登录客户端刷新设备撤销状态。 |
| `DELETE /api/devices/{installationId}` | 撤销安装实例、相关会话和主机链接。响应成功前等待 C++ 服务确认撤销。 |
| `GET /api/me` | 返回当前账号、角色、安装实例和 TURN 授权状态。 |

安装实例对象包含服务端分配的 `installationId`、Ed25519 公钥指纹、`clientType`、`name`、`platform`、创建时间、最近活动时间及其 `hosts` 列表。公钥 fingerprint 只能由一次性 challenge 签名验证后落库。主机链接还要求 C++ 的实际设备公钥指纹与该安装实例指纹一致。主机摘要从 C++ 设备表与 Presence 查询，不复制设备 ID、访问密码哈希、Presence 或会话表到 Node 数据库。浏览器控制端使用 WebCrypto 私钥签名安装 challenge，但不登记为远控主机。

桌面主机首次登录账号后，客户端使用安装实例签发的短效信令断言和同一把 Ed25519 密钥申请 C++ 服务分配主机 ID。信令端先验证安装实例授权和公钥指纹，再执行标准主机 ID 注册。客户端随后调用主机链接接口，将服务端返回的 ID 关联到当前安装实例。链接同步完成前该主机不能参与 ID Join。已关联主机的长期重连只需本机 Ed25519 设备密钥，账号 API 短期访问令牌到期不会使主机退出。

设备移除、账号禁用、密码安全重置以及绑定恢复会在账号数据库事务中追加带账号 ID、安装实例 ID、单调授权版本、事件类型和原因的设备授权事件。事件按 `eventId` 递增，读取始终限定当前账号。撤销同步到 C++ 主机链接仍由带版本号的持久 outbox 保证。

同账号免密码 Join 由 C++ 信令服务验证控制端和目标主机当前都关联到同一活动账号后授权，客户端目录只用于提示和体验，不构成授权凭据。跨账号连接继续使用目标主机 ID 与目标设备访问密码。IP 直连路径不访问账号 API。

## 管理员

| 方法与路径 | 用途 |
| --- | --- |
| `GET /api/admin/accounts?page=1&pageSize=50` | 稳定排序分页返回账号、角色、状态、安装实例数和 TURN 权限，同时返回 `total`、`pages`、`page` 和 `pageSize`。每页最多 100 项。 |
| `POST /api/admin/registration-emails` | 将邮箱加入注册白名单。 |
| `DELETE /api/admin/registration-emails` | 从注册白名单移除邮箱。 |
| `GET /api/admin/registration-emails` | 查询注册白名单。 |
| `PUT /api/admin/accounts/{accountId}/turn-access` | 设置 `{ "enabled": true|false }`，生成有序服务间同步事件。 |
| `POST /api/admin/accounts/{accountId}/disable` | 禁用账号并撤销其安装实例、会话和主机链接。 |

管理员角色只来源于唯一的 `CROSSDESK_ADMIN_EMAIL` 配置。配置为空或包含多个邮箱时服务启动失败。所有管理员路由均在服务端检查角色，客户端提交角色字段没有授权效果。

## 服务间接口

Node 账号服务使用持久 outbox 向 C++ HTTPS `/api/internal/account-installations`、`/api/internal/account-host-links` 和 `/api/internal/account-turn-access` 发送带版本号的 PUT 请求。两端共享 `CROSSDESK_INTERNAL_TOKEN`，C++ 使用常量时间比较验证 Bearer token。安装实例投影同步账号 ID、安装实例 ID、公钥指纹、客户端类型和授权版本。C++ 使用同一服务间密钥验证账号服务 HMAC 断言，在登录 challenge 完成时原子消费其随机 ID，并再次核对当前安装实例授权版本。

主机链接消息包含 `account_id`、`installation_id`、`host_device_id`、`public_key_fingerprint`、`version`、`revoked`。账号服务从已验证的安装实例公钥记录派生 fingerprint，客户端不能自报该字段。C++ 再与服务端已绑定的主机 Ed25519 公钥计算值比较。TURN 消息包含 `account_id`、`version`、`allowed`。C++ 对完全相同版本的重复请求返回成功，对较旧版本和同版本不同载荷返回冲突。已撤销的主机 ID 保留原账号与安装实例墓碑，不可转移到其他账号。

浏览器控制端以安装实例 Ed25519 私钥签署 C++ 返回的一次性登录 challenge。账号短效断言只作为该签名登录的账号授权输入。C++ 从断言和安装实例投影确定信令身份，不接受请求中自报的账号 ID。Join 的免密码授权要求服务端确认控制端安装实例和目标主机仍绑定到同一活动账号。跨账号目标通过目标密码验证。账号安装实例或主机链接撤销会关闭相应控制端、主机在线连接及活跃会话，恢复路径也会复核双方当前绑定。TURN 权限按双方授权 OR 判定，一方仍授权时保留会话。双方都撤销后，服务端结束未确认直连的相关会话并停止 TURN 凭证续签，已确认的直连会话继续工作。

`GET /api/internal/account-host-devices?account_id=...` 与 `GET /api/internal/account-turn-access?account_id=...` 返回 C++ 当前投影。账号服务只把当前有效链接中的主机摘要返回给用户 API。

内部 token、SMTP 163 授权码、TLS 私钥、挑战 HMAC Pepper 与 TURN shared secret 只能由服务端环境和只读 Secret 挂载提供。

## 账号 API 错误码

错误响应统一为 `{ "error": "stable_code", "message": "本地化提示" }`。客户端按 `error` 处理，不应解析 `message`。认证、挑战、授权、限流与服务同步使用稳定码，包括 `credentials_invalid`、`challenge_invalid`、`authentication_required`、`refresh_invalid`、`refresh_revoked`、`refresh_replayed`、`request_rate_limit`、`password_backoff`、`email_cooldown`、`admin_required`、`installation_not_found` 和 `revocation_sync_pending`。

只有配置在 `CROSSDESK_TRUST_PROXY` 中的精确代理 IP 才会被信任读取 `X-Forwarded-For`。代理应覆盖或正确追加该头，应用服务端口不得直接暴露给不可信网络。
