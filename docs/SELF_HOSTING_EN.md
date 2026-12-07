# Self-hosted services

CrossDesk ID signaling and the host-device directory run on the C++ [CrossDesk Server](https://github.com/yj116929/crossdesk-server). Email accounts, registration allowlists, client installations and TURN authorization run in this repository's Node `server/`. Clients no longer connect to CrossDesk public signaling, and there is no public-server selector or automatic fallback. IP-direct connections keep local authentication and do not call the account service.

## Deploy

Deploy the C++ service and Coturn using the [CrossDesk Server deployment guide](https://github.com/yj116929/crossdesk-server). A new project uses an empty device database. Compose defaults to `/var/lib/crossdesk/db/selfhost-v1/crossdesk-server.db`. Do not copy an old signaling database to this path.

Generate separate random secrets. Configure the same `CROSSDESK_INTERNAL_TOKEN` for C++ and the account service. The account service also requires one `CROSSDESK_ADMIN_EMAIL`, a `CROSSDESK_CHALLENGE_PEPPER` of at least 32 characters, a new account database directory, the signaling HTTPS URL and its trusted CA root. See the [account-service deployment guide](../server/server-deployment.md) for the full environment and Compose setup.

The account service binds to `127.0.0.1:8787` by default. Use an HTTPS reverse proxy to route client `/api/*` requests to it. The C++ signaling port serves HTTPS `GET /api/info` for service identity, version and account capabilities. The account service checks these capabilities before startup and fails closed on directory or authorization calls when signaling is unavailable.

Without SMTP 163 credentials, the account service reports `emailAuth=false`, and email registration and password recovery remain unavailable. Password login validates the email and password without SMTP. Mount the read-only SMTP configuration when the mailbox is ready.

## Configure clients

- Desktop clients use **Settings → Self-hosted server** to enter the signaling host and port. ID connections stop when no endpoint is configured. IP-direct remains available.
- Android, iOS and HarmonyOS use **Settings → Self-hosted server**. They reject the public `api.crossdesk.cn` signaling host.
- CLI requires `--server`. MCP configuration must specify `server` and `port`. Older MCP config versions are ignored and their device records are not migrated.
- The Web Client is a separate static project. When deploying `crossdesk-web-client`, set both `window.CROSSDESK_CONFIG.signalingUrl` and `serviceInfoUrl` before its scripts run. The page fetches HTTPS `/api/info` first and does not open a WebSocket when the service is unavailable or incompatible.

Signaling endpoints use a host or IP plus a port. Desktop, mobile and browser clients must trust the signaling TLS certificate. With a private CA, install the CA root you generated for your server. Do not disable certificate verification.

## Check capabilities

```sh
curl --cacert /path/to/crossdesk-server-ca.crt https://signal.example.net:9099/api/info
curl -fsS https://account.example.net/api/info
```

The C++ response must include `service=crossdesk-signal-server`, `api_version=1`, `device-key-login-v1`, `account-host-links-v1`, `account-turn-access-v1` and `same-account-passwordless-join-v1`. The account response must include `service=crossdesk-account-service`, `apiVersion=3` and `password-login-v1`. Public, missing, TLS-invalid or incompatible endpoints block ID signaling. These account and signaling checks do not affect IP-direct connections.
