import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign as signEd25519 } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createCrossDeskAccountService } from '../server.mjs';
import { createAccountsApi, syncPendingAccountState } from '../server/accounts.mjs';
import { openAccountStore } from '../server/account-store.mjs';
import { hashPassword } from '../server/passwords.mjs';
import { SignalAuthorityClient } from '../server/signal-authority.mjs';

const testChallengePepper = randomBytes(32).toString('base64url');
const testRefreshPepper = randomBytes(32).toString('base64url');

function tempDirectory() {
  return mkdtempSync(join(tmpdir(), 'crossdesk-account-test-'));
}

function bindInstallation(store, accountId, { clientType = 'desktop', name = 'test', platform = 'test' } = {}) {
  const pair = generateKeyPairSync('ed25519');
  const der = pair.publicKey.export({ format: 'der', type: 'spki' });
  const publicKey = der.subarray(der.length - 32).toString('hex');
  const challenge = store.createInstallationChallenge(accountId, { clientType, name, platform, publicKey });
  const signature = signEd25519(null, Buffer.from(challenge.transcript), pair.privateKey).toString('hex');
  return {
    installation: store.completeInstallationChallenge(accountId, {
      challengeId: challenge.challengeId,
      signature,
    }),
    publicKey,
    fingerprint: createHash('sha256').update(Buffer.from(publicKey, 'hex')).digest('hex'),
    pair,
    challenge,
  };
}

test('a new database is empty and legacy account tables are rejected', () => {
  const directory = tempDirectory();
  try {
    const legacyPath = join(directory, 'legacy.sqlite');
    const legacy = new DatabaseSync(legacyPath);
    legacy.exec('CREATE TABLE accounts (id TEXT PRIMARY KEY, email TEXT)');
    legacy.exec('PRAGMA user_version = 1');
    legacy.close();
    assert.throws(() => openAccountStore(legacyPath), /new empty database path/);

    const store = openAccountStore(join(directory, 'fresh.sqlite'), { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
    assert.deepEqual(store.accounts(), { accounts: [], total: 0 });
    assert.equal(store.pendingSyncEvents().length, 0);
    store.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('account service refuses to start without an available signaling authority', async () => {
  const env = {
    CROSSDESK_ADMIN_EMAIL: 'owner@example.com',
    CROSSDESK_INTERNAL_TOKEN: 'test-internal-token-with-more-than-32-bytes',
    CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
  };
  assert.throws(() => createCrossDeskAccountService(env), /CROSSDESK_SIGNAL_INTERNAL_URL is required/);

  const store = openAccountStore(':memory:', env);
  const service = createCrossDeskAccountService({
    ...env,
    CROSSDESK_SIGNAL_INTERNAL_URL: 'https://signal.example.test',
  }, {
    store,
    signalAuthority: {
      async verifyCapabilities() { throw new Error('signaling authority unavailable'); },
    },
  });
  try {
    await assert.rejects(service.listen(0, '127.0.0.1'), /signaling authority unavailable/);
    assert.equal(service.server.listening, false);
  } finally {
    await service.close();
  }
});

test('account service rejects a public or legacy signal endpoint without account capabilities', async () => {
  const client = new SignalAuthorityClient({
    baseUrl: 'https://signal.example.test',
    serviceToken: 'test-internal-token-with-more-than-32-bytes',
  });
  client.request = async () => ({
    service: 'crossdesk-signal-server',
    api_version: 1,
    account_host_links: false,
    capabilities: ['device-key-login-v1', 'session-recovery-v1'],
  });
  await assert.rejects(client.verifyCapabilities(), /does not support required account capabilities/);
});

test('account service verifies signaling capabilities and reconciles state before listening', async () => {
  const env = {
    CROSSDESK_ADMIN_EMAIL: 'owner@example.com',
    CROSSDESK_INTERNAL_TOKEN: 'test-internal-token-with-more-than-32-bytes',
    CROSSDESK_SIGNAL_INTERNAL_URL: 'https://signal.example.test',
    CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
  };
  const store = openAccountStore(':memory:', env);
  const owner = store.createAccount('owner@example.com');
  const synchronized = [];
  let capabilityChecks = 0;
  const service = createCrossDeskAccountService(env, {
    store,
    signalAuthority: {
      async verifyCapabilities() {
        capabilityChecks++;
        return { service: 'crossdesk-signal-server', api_version: 1 };
      },
      async applyTurnAccess(payload) { synchronized.push(payload); },
    },
  });
  try {
    const address = await service.listen(0, '127.0.0.1');
    assert.ok(address.port > 0);
    assert.equal(capabilityChecks, 1);
    assert.deepEqual(synchronized.map(({ account_id, version, allowed }) =>
      ({ account_id, version, allowed })), [{
      account_id: owner.account_id,
      version: 1,
      allowed: true,
    }]);
    assert.equal(store.pendingSyncEvents().length, 0);

    const response = await fetch(`http://127.0.0.1:${address.port}/healthz`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: 'ok' });
    assert.equal(capabilityChecks, 2);
  } finally {
    await service.close();
  }
});

test('email verification sends share a persistent 60-second cooldown per email', () => {
  const store = openAccountStore(':memory:');
  const start = 1_800_000_000_000;
  const first = store.reserveEmailSend('same@example.com', '198.51.100.1', 'register', start);
  store.finishEmailSend(first, 'delivered');
  assert.throws(() => store.reserveEmailSend(
    'same@example.com', '203.0.113.1', 'password-reset', start + 59_999),
  error => error.code === 'email_cooldown');

  const afterCooldown = store.reserveEmailSend(
    'same@example.com', '203.0.113.1', 'password-reset', start + 60_000);
  store.finishEmailSend(afterCooldown, 'delivered');

  for (let attempt = 0; attempt < 45; attempt++) {
    store.reserveEmailSend(`person${attempt}@example.com`, '192.0.2.10',
      attempt % 2 ? 'register' : 'password-reset', start + 120_001);
  }
  store.close();
});

test('password login works when email delivery is not configured', async () => {
  const email = 'owner@example.com';
  const password = randomBytes(24).toString('base64url');
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: email });
  store.createAccount(email, { passwordHash: await hashPassword(password) });
  const api = createAccountsApi({
    store,
    env: {
      CROSSDESK_ADMIN_EMAIL: email,
      CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
    },
  });
  const server = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/password-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).user.email, email);
  } finally {
    await new Promise(resolve => server.close(resolve));
    store.close();
  }
});

test('host-link and TURN state use ordered, retryable synchronization events', async () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const admin = store.createAccount('owner@example.com');
  store.allowRegistration('member@example.com', admin.account_id);
  const member = store.createAccount('member@example.com');
  const { installation } = bindInstallation(store, member.account_id,
    { clientType: 'desktop', name: 'Office PC', platform: 'windows' });
  const firstLink = store.linkHostDevice(member.account_id, installation.installation_id, '123456789');
  assert.equal(firstLink.version, 1);
  assert.equal(firstLink.changed, true);
  assert.equal(store.linkHostDevice(member.account_id, installation.installation_id, '123456789').changed, false);
  store.setTurnAccess(member.account_id, true, admin.account_id);

  const applied = [];
  const signalAuthority = {
    async applyHostLink(payload) { applied.push({ type: 'host_link', payload }); },
    async applyInstallation(payload) { applied.push({ type: 'installation', payload }); },
    async applyTurnAccess(payload) { applied.push({ type: 'turn_access', payload }); },
  };
  const firstSync = await syncPendingAccountState(store, signalAuthority);
  assert.equal(firstSync.pending, 0);
  assert.deepEqual(applied.map(event => event.type), ['installation', 'host_link', 'turn_access', 'turn_access']);
  assert.equal(applied[1].payload.version, 1);
  assert.equal(applied[2].payload.account_id, admin.account_id);
  assert.equal(applied[2].payload.version, 1);
  assert.equal(applied[2].payload.allowed, true);
  assert.equal(applied[3].payload.account_id, member.account_id);
  assert.equal(applied[3].payload.version, 2);
  assert.equal(applied[3].payload.allowed, true);
  assert.equal((await syncPendingAccountState(store, signalAuthority)).delivered, 0);

  store.setTurnAccess(member.account_id, false, admin.account_id);
  const revoked = store.revokeHostDevice(member.account_id, installation.installation_id, '123456789');
  assert.equal(revoked.version, 2);
  const { installation: adminInstallation } = bindInstallation(store, admin.account_id,
    { clientType: 'web', name: 'Admin browser', platform: 'test' });
  assert.throws(() => store.linkHostDevice(
    admin.account_id, adminInstallation.installation_id, '123456789'),
  error => error.code === 'host_device_already_linked');
  await syncPendingAccountState(store, signalAuthority);
  assert.deepEqual(applied.slice(-3).map(event => [event.type, event.payload.version]), [
    ['installation', 1], ['host_link', 2], ['turn_access', 3],
  ]);
  store.close();
});

test('device directory combines account installations with C++ summaries without copying host secrets', async () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const account = store.createAccount('owner@example.com');
  const { installation } = bindInstallation(store, account.account_id,
    { clientType: 'web', name: 'Browser', platform: 'macOS' });
  store.linkHostDevice(account.account_id, installation.installation_id, '123456789');
  const session = store.createSession(account.account_id, null, Date.now() + 60_000);
  const directory = [{
    account_id: account.account_id,
    installation_id: installation.installation_id,
    host_device_id: '123456789',
    online: true,
    last_online_at: 1_700_000_000,
    platform: 'windows',
    client_version: 'test',
    password_hash: 'must-not-escape',
    turn_secret: 'must-not-escape',
  }];
  const service = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  const api = createAccountsApi({
    store,
    signalAuthority: { async accountHostDevices() { return directory; }, async applyHostLink() {}, async applyTurnAccess() {} },
    env: { CROSSDESK_REFRESH_PEPPER: testRefreshPepper },
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  try {
    const base = `http://127.0.0.1:${service.address().port}`;
    const response = await fetch(`${base}/api/devices`, { headers: { Authorization: `Bearer ${session.token}` } });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.installations.length, 1);
    assert.equal(body.installations[0].hosts[0].id, '123456789');
    assert.equal(body.installations[0].hosts[0].online, true);
    assert.equal(JSON.stringify(body).includes('must-not-escape'), false);

    const unauthorized = await fetch(`${base}/api/devices`);
    assert.equal(unauthorized.status, 401);
  } finally {
    await new Promise(resolve => service.close(resolve));
    store.close();
  }
});

test('removing an installation persists revocation and waits for C++ acknowledgement', async () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const account = store.createAccount('owner@example.com');
  const { installation } = bindInstallation(store, account.account_id,
    { clientType: 'desktop', name: 'Host', platform: 'linux' });
  store.linkHostDevice(account.account_id, installation.installation_id, '123456789');
  const session = store.createSession(account.account_id, installation.installation_id, Date.now() + 60_000);
  const observerSession = store.createSession(account.account_id);
  const events = [];
  const service = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  const api = createAccountsApi({
    store,
    signalAuthority: {
      async applyHostLink(payload) { events.push(payload); },
      async applyInstallation(payload) { events.push(payload); },
      async applyTurnAccess() {},
      async accountHostDevices() { return []; },
    },
    env: { CROSSDESK_REFRESH_PEPPER: testRefreshPepper },
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${service.address().port}/api/devices/${installation.installation_id}`, {
      method: 'DELETE', headers: { Authorization: `Bearer ${session.token}` },
    });
    assert.equal(response.status, 200);
    assert.equal(events.length, 2);
    assert.equal(events[0].installation_id, installation.installation_id);
    assert.equal(events[0].revoked, true);
    assert.equal(events[0].version, 2);
    assert.equal(events[1].revoked, true);
    assert.equal(events[1].version, 2);
    assert.equal(store.authenticate(session.token), null);
    const eventResponse = await fetch(`http://127.0.0.1:${service.address().port}/api/devices/events`, {
      headers: { Authorization: `Bearer ${observerSession.token}` },
    });
    assert.equal(eventResponse.status, 200);
    assert.deepEqual((await eventResponse.json()).events.map(event => [
      event.installationId, event.authorizationVersion, event.eventType, event.reason,
    ]), [[installation.installation_id, 2, 'revoked', 'device_removed']]);
    assert.equal(store.pendingSyncEvents().length, 0);
  } finally {
    await new Promise(resolve => service.close(resolve));
    store.close();
  }
});

test('email registration and reset use separate challenges while password login uses no email code', async () => {
  const realNow = Date.now;
  let fakeNow = realNow();
  Date.now = () => fakeNow;
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const delivered = [];
  const signalAuthority = {
    async applyHostLink() {},
    async applyInstallation() {},
    async applyTurnAccess() {},
    async accountHostDevices() { return []; },
  };
  const api = createAccountsApi({
    store,
    signalAuthority,
    env: {
      CROSSDESK_ADMIN_EMAIL: 'owner@example.com',
      CROSSDESK_INTERNAL_TOKEN: 'test-internal-token-with-more-than-32-bytes',
      CROSSDESK_CHALLENGE_PEPPER: testChallengePepper,
      CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
    },
    sendEmail: async (email, code, purpose) => delivered.push({ email, code, purpose }),
  });
  const service = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  const post = async (path, body, token) => {
    const response = await fetch(`http://127.0.0.1:${service.address().port}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
    return { response, body: await response.json() };
  };
  try {
    const registrationPassword = randomBytes(24).toString('base64url');
    const resetPassword = randomBytes(24).toString('base64url');
    const wrongPassword = randomBytes(24).toString('base64url');
    const unknownResetStart = await post('/api/auth/password-reset/start', { email: 'missing@example.com' });
    assert.equal(unknownResetStart.response.status, 202);
    assert.equal(unknownResetStart.body.accepted, true);
    assert.equal(delivered.length, 0);

    const forbidden = await post('/api/auth/register/start', { email: 'blocked@example.com' });
    assert.equal(forbidden.response.status, 403);
    assert.equal(delivered.length, 0);

    const registrationStart = await post('/api/auth/register/start', { email: 'owner@example.com' });
    assert.equal(registrationStart.response.status, 202);
    assert.equal(delivered.at(-1).purpose, 'register');
    const registered = await post('/api/auth/register/verify', {
      challengeId: registrationStart.body.challengeId,
      code: delivered.at(-1).code,
      password: registrationPassword,
    });
    assert.equal(registered.response.status, 201);
    assert.equal(registered.body.user.admin, true);
    assert.equal(store.authenticate(registered.body.accessToken).email, 'owner@example.com');

    const keyPair = generateKeyPairSync('ed25519');
    const keyDer = keyPair.publicKey.export({ format: 'der', type: 'spki' });
    const publicKey = keyDer.subarray(keyDer.length - 32).toString('hex');
    const installChallenge = await post('/api/devices/challenge', {
      clientType: 'web', name: 'Test browser', platform: 'test', publicKey,
    }, registered.body.accessToken);
    assert.equal(installChallenge.response.status, 201);
    const forgedInstallation = await post('/api/devices/complete', {
      challengeId: installChallenge.body.challengeId,
      signature: '00'.repeat(64),
    }, registered.body.accessToken);
    assert.equal(forgedInstallation.response.status, 401);
    const installation = await post('/api/devices/complete', {
      challengeId: installChallenge.body.challengeId,
      signature: signEd25519(null, Buffer.from(installChallenge.body.transcript), keyPair.privateKey).toString('hex'),
    }, registered.body.accessToken);
    assert.equal(installation.response.status, 201);
    const registeredSession = store.authenticate(registered.body.accessToken);
    assert.equal(registeredSession.installationId, installation.body.installation.installationId);

    const expiredAccessToken = registered.body.accessToken;
    const originalRefreshToken = registered.body.refreshToken;
    fakeNow += 15 * 60_000 + 1;
    assert.equal(store.authenticate(expiredAccessToken), null);
    const renewed = await post('/api/auth/refresh', { refreshToken: originalRefreshToken });
    assert.equal(renewed.response.status, 200);
    assert.ok(renewed.body.expiresAt > fakeNow);
    assert.equal(store.authenticate(renewed.body.accessToken).installationId,
      installation.body.installation.installationId);
    const repeatedRenewal = await post('/api/auth/refresh', { refreshToken: originalRefreshToken });
    assert.deepEqual(repeatedRenewal.body, renewed.body);

    const accountPage = await fetch(`http://127.0.0.1:${service.address().port}/api/admin/accounts?page=1&pageSize=1`, {
      headers: { Authorization: `Bearer ${renewed.body.accessToken}` },
    });
    assert.equal(accountPage.status, 200);
    assert.deepEqual(await accountPage.json().then(result => ({
      page: result.page, pageSize: result.pageSize, total: result.total, accountCount: result.accounts.length,
    })), { page: 1, pageSize: 1, total: 1, accountCount: 1 });

    fakeNow += 30_001;
    const staleRefresh = await post('/api/auth/refresh', { refreshToken: originalRefreshToken });
    assert.equal(staleRefresh.response.status, 401);

    const badPassword = await post('/api/auth/password-login', {
      email: 'owner@example.com', password: wrongPassword,
    });
    assert.equal(badPassword.response.status, 401);
    const unknownAccount = await post('/api/auth/password-login', {
      email: 'missing@example.com', password: wrongPassword,
    });
    assert.equal(unknownAccount.response.status, badPassword.response.status);
    assert.equal(unknownAccount.body.error, badPassword.body.error);
    assert.equal(delivered.length, 1);

    fakeNow += 60_001;
    const login = await post('/api/auth/password-login', {
      email: 'owner@example.com', password: registrationPassword,
    });
    assert.equal(login.response.status, 200);
    assert.equal(delivered.length, 1);
    assert.equal(store.authenticate(login.body.accessToken).email, 'owner@example.com');

    fakeNow += 60_001;
    const resetStart = await post('/api/auth/password-reset/start', { email: 'owner@example.com' });
    assert.equal(resetStart.response.status, 202);
    assert.equal(resetStart.body.accepted, true);
    assert.deepEqual(Object.keys(resetStart.body).sort(), Object.keys(unknownResetStart.body).sort());
    const oldAccessToken = login.body.accessToken;
    const reset = await post('/api/auth/password-reset/complete', {
      challengeId: resetStart.body.challengeId,
      code: delivered.at(-1).code,
      password: resetPassword,
    });
    assert.equal(reset.response.status, 200);
    assert.equal(store.authenticate(oldAccessToken), null);
    const revokedRefresh = await post('/api/auth/refresh', { refreshToken: login.body.refreshToken });
    assert.equal(revokedRefresh.response.status, 401);
    assert.equal(store.installations(registered.body.user.id).length, 0);
    assert.deepEqual(store.deviceAuthorizationEvents(registered.body.user.id).map(event => [
      event.authorizationVersion, event.eventType, event.reason,
    ]), [[2, 'revoked', 'password_reset']]);
    assert.equal(store.pendingSyncEvents().length, 0);
  } finally {
    Date.now = realNow;
    await new Promise(resolve => service.close(resolve));
    store.close();
  }
});

test('browser authentication rotates refresh credentials through a scoped HttpOnly cookie', async () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const delivered = [];
  const api = createAccountsApi({
    store,
    env: {
      CROSSDESK_ADMIN_EMAIL: 'owner@example.com',
      CROSSDESK_INTERNAL_TOKEN: 'test-internal-token-with-more-than-32-bytes',
      CROSSDESK_CHALLENGE_PEPPER: testChallengePepper,
      CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
      CROSSDESK_WEB_ORIGINS: 'https://web.example.test',
    },
    sendEmail: async (email, code, purpose) => delivered.push({ email, code, purpose }),
  });
  const service = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => service.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${service.address().port}`;
  const post = async (path, body, headers = {}) => fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  try {
    const registrationStart = await post('/api/auth/register/start', { email: 'owner@example.com' }, {
      Origin: 'https://web.example.test',
    });
    const challenge = await registrationStart.json();
    const registration = await post('/api/auth/register/verify', {
      challengeId: challenge.challengeId,
      code: delivered.at(-1).code,
      password: randomBytes(24).toString('base64url'),
    }, { Origin: 'https://web.example.test' });
    assert.equal(registration.status, 201);
    const registrationBody = await registration.json();
    assert.equal('refreshToken' in registrationBody, false);
    const cookie = registration.headers.get('set-cookie');
    assert.match(cookie, /^__Host-crossdesk_refresh=[\w-]{43}; Path=\/; HttpOnly; Secure; SameSite=None;/);
    assert.equal(registration.headers.get('access-control-allow-origin'), 'https://web.example.test');
    assert.equal(registration.headers.get('access-control-allow-credentials'), 'true');

    const renewed = await post('/api/auth/refresh', {}, {
      Origin: 'https://web.example.test',
      Cookie: cookie.split(';', 1)[0],
    });
    assert.equal(renewed.status, 200);
    const renewedBody = await renewed.json();
    assert.equal('refreshToken' in renewedBody, false);
    assert.ok(renewedBody.accessToken);
    assert.match(renewed.headers.get('set-cookie'), /^__Host-crossdesk_refresh=[\w-]{43};/);

    const denied = await post('/api/auth/refresh', {}, {
      Origin: 'https://attacker.example',
      Cookie: cookie.split(';', 1)[0],
    });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error, 'origin_not_allowed');
  } finally {
    await new Promise(resolve => service.close(resolve));
    store.close();
  }
});
