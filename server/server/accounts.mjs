import { accountError, isAccountError, normalizeEmail, randomId } from './account-store.mjs';
import { setupEmailChallenges } from './email.mjs';
import { hashPassword, validatePassword, verifyPassword } from './passwords.mjs';
import { isIP } from 'node:net';
import { createHmac } from 'node:crypto';

const serviceInfo = Object.freeze({
  service: 'crossdesk-account-service',
  apiVersion: 3,
  database: 'new-empty-account-store',
  hostDirectoryAuthority: 'crossdesk-signal-server',
  capabilities: [
    'email-register-otp-v1',
    'password-login-v1',
    'password-reset-otp-v1',
    'account-installations-v1',
    'versioned-installation-authorization-v1',
    'short-signal-assertion-v1',
    'versioned-host-links-v1',
    'host-directory-proxy-v1',
    'turn-access-v1',
    'short-access-token-v1',
    'device-refresh-v1',
    'persistent-auth-challenges-v1',
    'admin-account-pagination-v1',
    'account-device-authz-version-v1',
  ],
});

function send(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

const browserRefreshCookie = '__Host-crossdesk_refresh';
const browserRefreshCookieOptions = 'Path=/; HttpOnly; Secure; SameSite=None; Max-Age=31536000';

function cookieValue(header, name) {
  if (typeof header !== 'string') return '';
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    const value = part.slice(separator + 1).trim();
    return /^[\w-]{43}$/.test(value) ? value : '';
  }
  return '';
}

async function readJSON(req, maxBytes = 16 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw accountError(413, 'request_too_large', '请求内容过大');
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw accountError(400, 'invalid_json', '请求内容无效');
  }
}

function bearerToken(req) {
  const match = /^Bearer ([\w-]{43})$/.exec(req.headers.authorization ?? '');
  return match?.[1] ?? '';
}

function publicUser(user) {
  return { id: user.account_id, email: user.email, admin: Boolean(user.is_admin) };
}

export async function syncPendingAccountState(store, signalAuthority, limit = 100) {
  if (!signalAuthority) return { delivered: 0, pending: store.pendingSyncEvents(limit).length };
  let delivered = 0;
  let lastError = null;
  for (const event of store.pendingSyncEvents(limit)) {
    try {
      const payload = JSON.parse(event.payloadJson);
      if (event.eventType === 'host_link') await signalAuthority.applyHostLink(payload);
      else if (event.eventType === 'turn_access') await signalAuthority.applyTurnAccess(payload);
      else if (event.eventType === 'installation') await signalAuthority.applyInstallation(payload);
      else throw new Error('Unsupported account synchronization event');
      store.markSyncEventDelivered(event.eventId);
      delivered++;
    } catch (error) {
      store.markSyncEventAttempt(event.eventId, Number.isInteger(error.statusCode) ? error.statusCode : 0);
      lastError = Number.isInteger(error.statusCode) ? `http_${error.statusCode}` : error.code ?? 'sync_failed';
      break;
    }
  }
  return { delivered, pending: store.pendingSyncEvents(limit).length, lastError };
}

async function getDeviceDirectory(store, signalAuthority, accountId) {
  const installations = store.installations(accountId);
  const references = store.hostLinkReferences(accountId);
  let hosts = [];
  if (references.length) {
    if (!signalAuthority) throw accountError(503, 'host_directory_unavailable', '主机设备目录暂不可用');
    hosts = await signalAuthority.accountHostDevices(accountId);
  }

  const referencesByKey = new Set(references.map(link => `${link.installationId}/${link.hostDeviceId}`));
  const hostsByInstallation = new Map(installations.map(device => [device.installationId, []]));
  for (const host of hosts) {
    const key = `${host.installation_id}/${host.host_device_id}`;
    if (!referencesByKey.has(key) || !hostsByInstallation.has(host.installation_id)) continue;
    hostsByInstallation.get(host.installation_id).push({
      id: host.host_device_id,
      online: host.online === true,
      lastOnlineAt: Number.isSafeInteger(host.last_online_at) ? host.last_online_at : null,
      platform: typeof host.platform === 'string' ? host.platform : '',
      clientVersion: typeof host.client_version === 'string' ? host.client_version : '',
    });
  }
  return installations.map(device => ({ ...device, hosts: hostsByInstallation.get(device.installationId) }));
}

export function createAccountsApi({ store, signalAuthority = null, sendEmail, env = {} }) {
  const email = setupEmailChallenges(env, store, sendEmail);
  const refreshPepper = env.CROSSDESK_REFRESH_PEPPER;
  if (typeof refreshPepper !== 'string' || refreshPepper.length < 32) {
    throw new Error('CROSSDESK_REFRESH_PEPPER must contain at least 32 characters');
  }
  const signalAssertionSecret = env.CROSSDESK_INTERNAL_TOKEN;
  const configuredProxyAddresses = (env.CROSSDESK_TRUST_PROXY || '').split(',')
    .map(value => value.trim()).filter(Boolean);
  if (configuredProxyAddresses.some(value => !isIP(value))) {
    throw new Error('CROSSDESK_TRUST_PROXY must contain exact trusted proxy IP addresses');
  }
  const trustedProxyAddresses = new Set(configuredProxyAddresses);
  const webOrigins = new Set((env.CROSSDESK_WEB_ORIGINS || '').split(',')
    .map(value => value.trim()).filter(Boolean));
  for (const origin of webOrigins) {
    let parsed;
    try { parsed = new URL(origin); } catch { throw new Error('CROSSDESK_WEB_ORIGINS must contain exact HTTPS origins'); }
    if (parsed.protocol !== 'https:' || parsed.origin !== origin || parsed.username || parsed.password ||
        parsed.pathname !== '/' || parsed.search || parsed.hash) {
      throw new Error('CROSSDESK_WEB_ORIGINS must contain exact HTTPS origins');
    }
  }

  function browserOrigin(req, res) {
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return '';
    if (!webOrigins.has(origin)) throw accountError(403, 'origin_not_allowed', '浏览器来源未获授权');
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Vary', 'Origin');
    return origin;
  }

  function sendBrowserSession(req, res, status, session) {
    if (!browserOrigin(req, res)) return send(res, status, session);
    res.setHeader('Set-Cookie', `${browserRefreshCookie}=${session.refreshToken}; ${browserRefreshCookieOptions}`);
    const { refreshToken, ...browserSession } = session;
    return send(res, status, browserSession);
  }

  function normalizedIp(value) {
    return value.startsWith('::ffff:') && isIP(value.slice(7)) ? value.slice(7) : value;
  }

  function sourceIp(req) {
    const peer = normalizedIp(req.socket.remoteAddress || 'unknown');
    const forwarded = req.headers['x-forwarded-for'];
    if (!trustedProxyAddresses.has(peer) || typeof forwarded !== 'string') return peer.slice(0, 64);
    const chain = forwarded.split(',').map(value => value.trim());
    if (chain.length > 16 || chain.some(value => value.length > 64 || !isIP(normalizedIp(value)))) {
      return peer.slice(0, 64);
    }
    let current = peer;
    for (let index = chain.length - 1; index >= 0 && trustedProxyAddresses.has(current); index--) {
      current = normalizedIp(chain[index]);
    }
    return current.slice(0, 64);
  }

  function limitIp(req, purpose, limit, windowMs = 60_000) {
    store.limitAuthRequest(sourceIp(req), purpose, limit, windowMs);
  }

  function createSession(accountId) {
    const session = store.createAuthenticatedSession(accountId, refreshPepper);
    return {
      user: publicUser(session.user),
      accessToken: session.token,
      refreshToken: session.refreshToken,
      expiresAt: session.expiresAt,
      requiresInstallationBinding: true,
    };
  }

  async function route(req, res, url) {
    const method = req.method;
    const path = url.pathname;
    if (req.headers.origin) browserOrigin(req, res);
    if (method === 'OPTIONS') {
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
    if (method === 'GET' && path === '/api/info') {
      return send(res, 200, { ...serviceInfo, emailAuth: email.enabled });
    }

    if (method === 'POST' && path === '/api/auth/register/start') {
      const body = await readJSON(req);
      return send(res, 202, await email.issue(body.email, 'register', sourceIp(req)));
    }
    if (method === 'POST' && path === '/api/auth/register/verify') {
      limitIp(req, 'register-verify', 30);
      const body = await readJSON(req);
      validatePassword(body.password);
      const emailAddress = email.verify(body.challengeId, 'register', body.code);
      const passwordHash = await hashPassword(body.password);
      const user = store.createAccount(emailAddress, { passwordHash });
      return sendBrowserSession(req, res, 201, await createSession(user.account_id));
    }
    if (method === 'POST' && path === '/api/auth/password-login') {
      limitIp(req, 'password-login', 20);
      const body = await readJSON(req);
      const address = normalizeEmail(body.email);
      store.checkPasswordFailure(address, sourceIp(req));
      const user = store.findAccountByEmail(address);
      const passwordMatches = await verifyPassword(body.password, user?.password_hash);
      if (!user || user.disabled || !passwordMatches) {
        store.recordPasswordFailure(address, sourceIp(req));
        throw accountError(401, 'credentials_invalid', '邮箱或密码不正确');
      }
      store.clearPasswordFailures(address, sourceIp(req));
      return sendBrowserSession(req, res, 200, await createSession(user.account_id));
    }
    if (method === 'POST' && path === '/api/auth/password-reset/start') {
      const body = await readJSON(req);
      const result = await email.issue(body.email, 'password-reset', sourceIp(req));
      return send(res, 202, { accepted: true, ...result });
    }
    if (method === 'POST' && path === '/api/auth/password-reset/complete') {
      limitIp(req, 'password-reset-complete', 10);
      const body = await readJSON(req);
      const address = email.verify(body.challengeId, 'password-reset', body.code);
      const accountId = store.resetPassword(address, await hashPassword(body.password));
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'revocation_sync_pending', '密码已更新，服务端正在确认设备撤销');
      return send(res, 200, { ok: true, accountId });
    }
    if (method === 'POST' && path === '/api/auth/refresh') {
      limitIp(req, 'auth-refresh', 60);
      const body = await readJSON(req);
      const origin = req.headers.origin ? browserOrigin(req, res) : '';
      const refreshToken = origin
        ? cookieValue(req.headers.cookie, browserRefreshCookie)
        : body.refreshToken;
      const renewed = store.refreshSession(refreshToken, refreshPepper);
      if (!origin) return send(res, 200, renewed);
      res.setHeader('Set-Cookie', `${browserRefreshCookie}=${renewed.refreshToken}; ${browserRefreshCookieOptions}`);
      const { refreshToken: rotatedRefreshToken, ...browserRenewal } = renewed;
      return send(res, 200, browserRenewal);
    }

    const user = store.authenticate(bearerToken(req));
    if (!user) throw accountError(401, 'authentication_required', '请先登录账号');
    if (method === 'GET' && path === '/api/me') {
      return send(res, 200, {
        user: { id: user.id, email: user.email, admin: user.admin },
        installationId: user.installationId,
        expiresAt: user.expiresAt,
        relayAvailable: store.hasTurnAccess(user.id),
      });
    }
    if (method === 'POST' && path === '/api/auth/signal-assertion') {
      limitIp(req, 'signal-assertion', 30);
      if (!user.installationId) {
        throw accountError(403, 'installation_session_required', '请先在此客户端完成安装实例绑定');
      }
      if (typeof signalAssertionSecret !== 'string' || signalAssertionSecret.length < 32) {
        throw accountError(503, 'signal_assertion_unavailable', '信令账号验证暂不可用');
      }
      const installation = store.installationForAssertion(user.id, user.installationId);
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'authorization_sync_pending', '账号设备授权正在同步到信令服务');
      const issuedAt = Math.floor(Date.now() / 1000);
      const claims = {
        iss: 'crossdesk-account-service',
        aud: 'crossdesk-signal-server',
        sub: user.id,
        installation_id: user.installationId,
        public_key_fingerprint: installation.public_key_fingerprint,
        authz_version: installation.authz_version,
        client_type: installation.client_type,
        iat: issuedAt,
        exp: issuedAt + 120,
        jti: randomId(24),
      };
      const encoded = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const signature = createHmac('sha256', signalAssertionSecret)
        .update(`crossdesk.signal-assertion.v1.${encoded}`).digest('base64url');
      return send(res, 200, { assertion: `${encoded}.${signature}`, expiresAt: claims.exp * 1000 });
    }
    if (method === 'POST' && path === '/api/auth/logout') {
      const loggedOut = store.logout(user);
      if (req.headers.origin) {
        res.setHeader('Set-Cookie', `${browserRefreshCookie}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`);
      }
      return send(res, 200, { ok: loggedOut });
    }
    if (method === 'POST' && path === '/api/devices/challenge') {
      limitIp(req, 'installation-bind-challenge', 30);
      const body = await readJSON(req);
      const challenge = store.createInstallationChallenge(user.id, {
        clientType: body.clientType,
        name: body.name,
        platform: body.platform,
        publicKey: body.publicKey,
      });
      return send(res, 201, challenge);
    }
    if (method === 'POST' && path === '/api/devices/complete') {
      const body = await readJSON(req);
      const device = store.completeInstallationChallenge(user.id, {
        challengeId: body.challengeId,
        signature: body.signature,
        sessionId: user.sessionId,
      });
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'authorization_sync_pending', '账号设备授权正在同步到信令服务');
      return send(res, 201, {
        installation: {
          installationId: device.installation_id,
          clientType: device.client_type,
          name: device.name,
          platform: device.platform,
          createdAt: device.created_at,
        },
      });
    }
    const hostLinksMatch = /^\/api\/devices\/([\w-]{24})\/host-links$/.exec(path);
    if (hostLinksMatch && method === 'POST') {
      const installationId = hostLinksMatch[1];
      if (user.installationId !== installationId) {
        throw accountError(403, 'installation_session_required', '请在已绑定的客户端安装实例中完成主机设备关联');
      }
      const body = await readJSON(req);
      const link = store.linkHostDevice(user.id, installationId, body.hostDeviceId);
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'host_link_sync_pending', '主机设备关联等待信令服务确认');
      return send(res, 200, {
        ok: true,
        hostDeviceId: link.host_device_id,
        version: link.version,
        changed: link.changed,
      });
    }
    if (method === 'GET' && path === '/api/devices') {
      const devices = await getDeviceDirectory(store, signalAuthority, user.id);
      return send(res, 200, {
        installations: devices.map(device => ({
          ...device,
          current: device.installationId === user.installationId,
        })),
      });
    }
    if (method === 'GET' && path === '/api/devices/events') {
      const afterEventId = Number(url.searchParams.get('afterEventId') ?? '0');
      const limit = Number(url.searchParams.get('limit') ?? '100');
      if (!Number.isSafeInteger(afterEventId) || afterEventId < 0 ||
          !Number.isSafeInteger(limit) || limit < 1 || limit > 500) {
        throw accountError(400, 'invalid_pagination', '分页参数无效');
      }
      return send(res, 200, {
        events: store.deviceAuthorizationEvents(user.id, afterEventId, limit),
      });
    }
    if (method === 'DELETE' && path.startsWith('/api/devices/')) {
      const installationId = decodeURIComponent(path.slice('/api/devices/'.length));
      if (!/^[\w-]{24}$/.test(installationId)) throw accountError(400, 'invalid_installation_id', '客户端安装标识无效');
      store.revokeInstallation(user.id, installationId);
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'revocation_sync_pending', '设备撤销已保存，等待信令服务确认');
      return send(res, 200, { ok: true, installationId, revoked: true });
    }

    if (path === '/api/admin/accounts' && method === 'GET') {
      if (!user.admin) throw accountError(403, 'admin_required', '需要管理员权限');
      const page = Number(url.searchParams.get('page') ?? '1');
      const pageSize = Number(url.searchParams.get('pageSize') ?? '50');
      if (!Number.isSafeInteger(page) || page < 1 || !Number.isSafeInteger(pageSize) || pageSize < 1 || pageSize > 100 ||
          page > Math.floor(Number.MAX_SAFE_INTEGER / pageSize)) {
        throw accountError(400, 'invalid_pagination', '分页参数无效');
      }
      const result = store.accounts({ limit: pageSize, offset: (page - 1) * pageSize });
      return send(res, 200, { ...result, page, pageSize, pages: Math.ceil(result.total / pageSize) });
    }
    const disableMatch = /^\/api\/admin\/accounts\/([\w-]{24})\/disable$/.exec(path);
    if (disableMatch && method === 'POST') {
      if (!user.admin) throw accountError(403, 'admin_required', '需要管理员权限');
      store.disableAccount(disableMatch[1]);
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'revocation_sync_pending', '账号已禁用，等待信令服务确认撤销');
      return send(res, 200, { ok: true });
    }
    if (path === '/api/admin/registration-emails' && method === 'GET') {
      if (!user.admin) throw accountError(403, 'admin_required', '需要管理员权限');
      return send(res, 200, { emails: store.registrationEmails() });
    }
    if (path === '/api/admin/registration-emails' && ['POST', 'DELETE'].includes(method)) {
      if (!user.admin) throw accountError(403, 'admin_required', '需要管理员权限');
      const body = await readJSON(req);
      const changed = method === 'POST'
        ? store.allowRegistration(body.email, user.id)
        : store.removeRegistration(body.email);
      return send(res, 200, { ok: true, changed, emails: store.registrationEmails() });
    }
    const turnMatch = /^\/api\/admin\/accounts\/([\w-]{24})\/turn-access$/.exec(path);
    if (turnMatch && method === 'PUT') {
      if (!user.admin) throw accountError(403, 'admin_required', '需要管理员权限');
      const body = await readJSON(req);
      if (typeof body.enabled !== 'boolean') throw accountError(400, 'invalid_turn_access', 'TURN 权限值无效');
      const relayAvailable = store.setTurnAccess(turnMatch[1], body.enabled, user.id);
      const sync = await syncPendingAccountState(store, signalAuthority);
      if (sync.pending) throw accountError(503, 'turn_sync_pending', 'TURN 权限变更等待信令服务确认');
      return send(res, 200, { accountId: turnMatch[1], relayAvailable });
    }
    throw accountError(404, 'route_not_found', '接口不存在');
  }

  return {
    http(req, res) {
      let url;
      try {
        url = new URL(req.url ?? '/', 'http://localhost');
      } catch {
        send(res, 400, { error: 'invalid_url', message: '请求地址无效' });
        return true;
      }
      if (!url.pathname.startsWith('/api/')) return false;
      route(req, res, url).catch(error => {
        if (res.headersSent) return;
        const status = isAccountError(error) ? error.status : 500;
        send(res, status, {
          error: isAccountError(error) ? error.code : 'account_service_error',
          message: isAccountError(error) && status < 500 ? error.message : '账号服务暂不可用',
        });
      });
      return true;
    },
    info() { return serviceInfo; },
  };
}
