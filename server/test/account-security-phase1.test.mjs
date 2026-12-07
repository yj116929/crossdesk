import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomBytes, sign as signEd25519 } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createAccountsApi } from '../server/accounts.mjs';
import { openAccountStore, randomId } from '../server/account-store.mjs';
import { hashPassword } from '../server/passwords.mjs';

const adminEmail = 'owner@example.com';
const challengePepper = randomBytes(32).toString('base64url');
const refreshPepper = randomBytes(32).toString('base64url');

function temporaryDirectory() {
  return mkdtempSync(join(tmpdir(), 'crossdesk-account-security-'));
}

function bindInstallation(store, accountId, sessionId, now) {
  const pair = generateKeyPairSync('ed25519');
  const der = pair.publicKey.export({ format: 'der', type: 'spki' });
  const publicKey = der.subarray(der.length - 32).toString('hex');
  const challenge = store.createInstallationChallenge(accountId, {
    clientType: 'desktop', name: 'Remote host', platform: 'test', publicKey,
  }, now);
  const signature = signEd25519(null, Buffer.from(challenge.transcript), pair.privateKey).toString('hex');
  const installation = store.completeInstallationChallenge(accountId, {
    challengeId: challenge.challengeId, signature, sessionId,
  }, now);
  return { installation, pair, publicKey };
}

test('the configured administrator is unique and administrator account queries paginate stably', () => {
  assert.throws(() => openAccountStore(':memory:', {
    CROSSDESK_ADMIN_EMAIL: 'owner@example.com,other@example.com',
  }), /exactly one valid CROSSDESK_ADMIN_EMAIL/);

  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const admin = store.createAccount(adminEmail);
  for (const email of ['one@example.com', 'two@example.com', 'three@example.com']) {
    store.allowRegistration(email, admin.account_id);
    store.createAccount(email);
  }

  const firstPage = store.accounts({ limit: 2, offset: 0 });
  const secondPage = store.accounts({ limit: 2, offset: 2 });
  assert.equal(firstPage.total, 4);
  assert.equal(firstPage.accounts.length, 2);
  assert.equal(secondPage.accounts.length, 2);
  assert.equal(new Set([...firstPage.accounts, ...secondPage.accounts].map(item => item.accountId)).size, 4);
  assert.equal([...firstPage.accounts, ...secondPage.accounts].filter(item => item.isAdmin).length, 1);
  store.close();
});

test('schema 4 databases upgrade transactionally and receive finite legacy access expiries', () => {
  const directory = temporaryDirectory();
  const database = join(directory, 'accounts.sqlite');
  const legacy = new DatabaseSync(database);
  legacy.exec(`
    CREATE TABLE accounts (
      account_id TEXT PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT,
      is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
      turn_version INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    );
    CREATE TABLE registration_allowlist (email TEXT PRIMARY KEY, created_by TEXT, created_at INTEGER NOT NULL);
    CREATE TABLE turn_access (account_id TEXT PRIMARY KEY, updated_by TEXT, updated_at INTEGER NOT NULL);
    CREATE TABLE account_devices (
      installation_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, client_type TEXT NOT NULL,
      name TEXT NOT NULL, platform TEXT NOT NULL, public_key_fingerprint TEXT,
      created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
      authz_version INTEGER NOT NULL DEFAULT 1, revoked_at INTEGER
    );
    CREATE TABLE host_device_links (
      host_device_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, installation_id TEXT NOT NULL,
      public_key_fingerprint TEXT NOT NULL, version INTEGER NOT NULL, revoked INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE account_sessions (
      session_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, installation_id TEXT,
      token_hash TEXT NOT NULL, expires_at INTEGER, revoked_at INTEGER, created_at INTEGER NOT NULL
    );
    CREATE TABLE auth_challenges (
      challenge_id TEXT PRIMARY KEY, email TEXT NOT NULL, purpose TEXT NOT NULL,
      proof_hash TEXT NOT NULL, attempts INTEGER NOT NULL, expires_at INTEGER,
      consumed_at INTEGER, created_at INTEGER NOT NULL
    );
    CREATE TABLE auth_email_send_events (
      event_id INTEGER PRIMARY KEY, email TEXT NOT NULL, source_ip TEXT NOT NULL, created_at INTEGER NOT NULL
    );
    CREATE TABLE account_device_bind_challenges (
      challenge_id TEXT PRIMARY KEY, account_id TEXT, installation_id TEXT, client_type TEXT,
      name TEXT, platform TEXT, public_key TEXT, nonce TEXT, attempts INTEGER,
      expires_at INTEGER, created_at INTEGER
    );
    CREATE TABLE account_sync_outbox (
      event_id INTEGER PRIMARY KEY, event_type TEXT NOT NULL, aggregate_id TEXT NOT NULL,
      version INTEGER NOT NULL, payload_json TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      last_status INTEGER, created_at INTEGER NOT NULL, delivered_at INTEGER
    );
    INSERT INTO accounts (account_id, email, created_at) VALUES ('legacy-account', 'legacy@example.com', 1700000000000);
    INSERT INTO account_sessions (session_id, account_id, token_hash, created_at)
      VALUES ('legacy-session', 'legacy-account', 'legacy-hash', 1700000000000);
    PRAGMA user_version = 4;
  `);
  legacy.close();

  const store = openAccountStore(database, { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const migrated = new DatabaseSync(database);
  const expiry = migrated.prepare(`SELECT expires_at FROM account_sessions WHERE session_id = 'legacy-session'`).get().expires_at;
  assert.equal(expiry, 1_700_000_900_000);
  assert.equal(migrated.prepare('PRAGMA user_version').get().user_version, 8);
  assert.ok(migrated.prepare(`SELECT name FROM sqlite_master WHERE name = 'device_credentials'`).get());
  migrated.close();
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

test('OTP challenges persist, isolate purposes, expire, count attempts and consume once', () => {
  const directory = temporaryDirectory();
  const database = join(directory, 'accounts.sqlite');
  const now = 1_800_000_000_000;
  const challengeId = randomId(32);
  const code = '482731';
  const proofHash = createHmac('sha256', challengePepper)
    .update(`${challengeId}:${code}`).digest('base64url');
  let store = openAccountStore(database, { CROSSDESK_ADMIN_EMAIL: adminEmail });
  store.createAuthChallenge({
    challengeId, email: adminEmail, purpose: 'register', proofHash,
    expiresAt: now + 300_000, now,
  });
  store.activateAuthChallenge(challengeId);
  store.limitAuthRequest('203.0.113.5', 'register-verify', 1, 60_000, now);

  const db = new DatabaseSync(database);
  const persisted = db.prepare('SELECT proof_hash FROM auth_challenges WHERE challenge_id = ?').get(challengeId);
  assert.notEqual(persisted.proof_hash, code);
  db.close();
  store.close();

  store = openAccountStore(database, { CROSSDESK_ADMIN_EMAIL: adminEmail });
  assert.throws(() => store.limitAuthRequest('203.0.113.5', 'register-verify', 1, 60_000, now + 1),
    error => error.code === 'request_rate_limit');
  assert.deepEqual(store.verifyAuthChallenge(challengeId, 'password-reset', proofHash, now + 2), { valid: false });
  assert.deepEqual(store.verifyAuthChallenge(challengeId, 'register', proofHash, now + 3), {
    valid: true, email: adminEmail,
  });
  assert.deepEqual(store.verifyAuthChallenge(challengeId, 'register', proofHash, now + 4), { valid: false });

  const limitedChallengeId = randomId(32);
  const limitedProof = createHmac('sha256', challengePepper)
    .update(`${limitedChallengeId}:${code}`).digest('base64url');
  store.createAuthChallenge({
    challengeId: limitedChallengeId, email: adminEmail, purpose: 'password-reset',
    proofHash: limitedProof, expiresAt: now + 300_000, now,
  });
  store.activateAuthChallenge(limitedChallengeId);
  for (let attempt = 0; attempt < 5; attempt++) {
    assert.deepEqual(store.verifyAuthChallenge(
      limitedChallengeId, 'password-reset', 'wrong-proof', now + 5 + attempt), { valid: false });
  }
  assert.deepEqual(store.verifyAuthChallenge(limitedChallengeId, 'password-reset', limitedProof, now + 11), {
    valid: false,
  });

  const expiredChallengeId = randomId(32);
  store.createAuthChallenge({
    challengeId: expiredChallengeId, email: adminEmail, purpose: 'password-reset',
    proofHash, expiresAt: now + 1, now,
  });
  store.activateAuthChallenge(expiredChallengeId);
  assert.deepEqual(store.verifyAuthChallenge(expiredChallengeId, 'password-reset', proofHash, now + 1), {
    valid: false,
  });
  for (let attempt = 0; attempt < 10; attempt++) {
    store.recordPasswordFailure('distributed@example.com', `198.51.100.${attempt + 1}`, now + 2 + attempt);
  }
  assert.throws(() => store.checkPasswordFailure('distributed@example.com', '203.0.113.80', now + 20),
    error => error.code === 'password_backoff');
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

test('SMTP failure removes its inactive challenge and preserves the 60-second email cooldown', async () => {
  const directory = temporaryDirectory();
  const database = join(directory, 'accounts.sqlite');
  const store = openAccountStore(database, { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const api = createAccountsApi({
    store,
    env: {
      CROSSDESK_ADMIN_EMAIL: adminEmail,
      CROSSDESK_CHALLENGE_PEPPER: challengePepper,
      CROSSDESK_REFRESH_PEPPER: refreshPepper,
    },
    async sendEmail() { throw new Error('SMTP unavailable'); },
  });
  const server = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/register/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: adminEmail }),
    });
    assert.equal(response.status, 502);
    const db = new DatabaseSync(database);
    assert.equal(db.prepare('SELECT COUNT(*) AS total FROM auth_challenges').get().total, 0);
    const failedSend = db.prepare(`SELECT status, created_at FROM auth_email_send_events
      ORDER BY event_id DESC LIMIT 1`).get();
    assert.equal(failedSend.status, 'failed');
    db.close();
    assert.throws(() => store.reserveEmailSend(adminEmail, '127.0.0.1', 'register', failedSend.created_at + 1),
      error => error.code === 'email_cooldown');
  } finally {
    await new Promise(resolve => server.close(resolve));
    store.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('email limiting enforces only a per-address cooldown across verification purposes', () => {
  const store = openAccountStore(':memory:');
  const start = 1_800_000_000_000;
  const first = store.reserveEmailSend('pair@example.com', '203.0.113.10', 'register', start);
  store.finishEmailSend(first, 'delivered');
  assert.throws(() => store.reserveEmailSend(
    'pair@example.com', '203.0.113.10', 'password-reset', start + 59_999),
  error => error.code === 'email_cooldown');

  store.reserveEmailSend('pair@example.com', '198.51.100.10', 'password-reset', start + 60_000);
  for (let index = 0; index < 45; index++) {
    store.reserveEmailSend(`user${index}@example.test`, '203.0.113.10',
      index % 2 ? 'register' : 'password-reset', start + 60_000);
  }
  store.close();
});

test('expired access tokens renew silently and device revocation invalidates refresh authorization', () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const account = store.createAccount(adminEmail);
  const now = 1_800_000_000_000;
  const session = store.createSession(account.account_id, null, now + 15 * 60_000, now);
  const initialRefreshToken = store.createDeviceCredential(session.sessionId, refreshPepper, now);
  const { installation, pair, publicKey } = bindInstallation(store, account.account_id, session.sessionId, now);
  const secondLogin = store.createAuthenticatedSession(account.account_id, refreshPepper, null, now + 1);
  const sameDeviceChallenge = store.createInstallationChallenge(account.account_id, {
    clientType: 'desktop', name: 'Remote host', platform: 'test', publicKey,
  }, now + 2);
  const sameDeviceSignature = signEd25519(
    null, Buffer.from(sameDeviceChallenge.transcript), pair.privateKey).toString('hex');
  const sameDevice = store.completeInstallationChallenge(account.account_id, {
    challengeId: sameDeviceChallenge.challengeId,
    signature: sameDeviceSignature,
    sessionId: secondLogin.sessionId,
  }, now + 3);
  assert.equal(sameDevice.installation_id, installation.installation_id);
  assert.equal(sameDevice.authz_version, 1);

  store.allowRegistration('member@example.com', account.account_id);
  const otherAccount = store.createAccount('member@example.com');
  assert.throws(() => store.createInstallationChallenge(otherAccount.account_id, {
    clientType: 'desktop', name: 'Duplicate key', platform: 'test', publicKey,
  }, now + 4), error => error.code === 'installation_key_already_bound');

  assert.equal(store.authenticate(session.token, session.expiresAt), null);
  const firstRenewal = store.refreshSession(initialRefreshToken, refreshPepper, session.expiresAt + 1);
  const retryRenewal = store.refreshSession(initialRefreshToken, refreshPepper, session.expiresAt + 2);
  assert.deepEqual(retryRenewal, firstRenewal);
  assert.equal(store.authenticate(firstRenewal.accessToken, session.expiresAt + 2).installationId,
    installation.installation_id);
  assert.throws(() => store.refreshSession(initialRefreshToken, refreshPepper, session.expiresAt + 30_001),
    error => error.code === 'refresh_replayed');

  store.revokeInstallation(account.account_id, installation.installation_id, session.expiresAt + 30_002);
  assert.equal(store.authenticate(firstRenewal.accessToken, session.expiresAt + 30_002), null);
  assert.throws(() => store.refreshSession(firstRenewal.refreshToken, refreshPepper, session.expiresAt + 30_003),
    error => error.code === 'refresh_revoked');

  const reauthenticated = store.createAuthenticatedSession(
    account.account_id, refreshPepper, null, session.expiresAt + 30_004);
  const rebindChallenge = store.createInstallationChallenge(account.account_id, {
    clientType: 'desktop', name: 'Remote host', platform: 'test', publicKey,
  }, session.expiresAt + 30_005);
  const rebindSignature = signEd25519(
    null, Buffer.from(rebindChallenge.transcript), pair.privateKey).toString('hex');
  const rebound = store.completeInstallationChallenge(account.account_id, {
    challengeId: rebindChallenge.challengeId,
    signature: rebindSignature,
    sessionId: reauthenticated.sessionId,
  }, session.expiresAt + 30_006);
  assert.equal(rebound.installation_id, installation.installation_id);
  assert.equal(rebound.authz_version, 3);
  assert.equal(store.authenticate(reauthenticated.token, session.expiresAt + 30_006).installationId,
    installation.installation_id);
  assert.deepEqual(store.deviceAuthorizationEvents(account.account_id).map(event => [
    event.authorizationVersion, event.eventType, event.reason,
  ]), [
    [2, 'revoked', 'device_removed'],
    [3, 'restored', 'device_rebound'],
  ]);
  store.close();
});

test('account disable appends versioned revocation events for every active installation', () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const admin = store.createAccount(adminEmail);
  store.allowRegistration('member@example.com', admin.account_id);
  const member = store.createAccount('member@example.com');
  const session = store.createSession(member.account_id);
  const { installation } = bindInstallation(store, member.account_id, session.sessionId, Date.now());

  store.disableAccount(member.account_id);
  assert.deepEqual(store.deviceAuthorizationEvents(member.account_id).map(event => [
    event.installationId, event.authorizationVersion, event.eventType, event.reason,
  ]), [[installation.installation_id, 2, 'revoked', 'account_disabled']]);
  assert.equal(store.authenticate(session.token), null);
  store.close();
});

test('X-Forwarded-For is honored only across configured trusted proxy hops', async () => {
  const directory = temporaryDirectory();
  const database = join(directory, 'accounts.sqlite');
  const store = openAccountStore(database);
  const api = createAccountsApi({
    store,
    env: {
      CROSSDESK_REFRESH_PEPPER: refreshPepper,
      CROSSDESK_TRUST_PROXY: '127.0.0.1,10.0.0.1',
    },
  });
  const server = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/password-login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.200, 203.0.113.7, 10.0.0.1',
      },
      body: JSON.stringify({ email: adminEmail, password: 'invalid-test-password' }),
    });
    assert.equal(response.status, 401);
    const db = new DatabaseSync(database);
    const event = db.prepare(`SELECT source_ip FROM auth_request_events
      WHERE purpose = 'password-login' ORDER BY event_id DESC LIMIT 1`).get();
    assert.equal(event.source_ip, '203.0.113.7');
    db.close();
  } finally {
    await new Promise(resolve => server.close(resolve));
    store.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('unexpected storage errors map to the stable generic service error code', async () => {
  const api = createAccountsApi({
    store: {
      limitAuthRequest() {},
      refreshSession() { throw Object.assign(new Error('sensitive internal detail'), { code: 'SECRET_DETAIL', status: 418 }); },
    },
    env: { CROSSDESK_REFRESH_PEPPER: refreshPepper },
  });
  const server = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: randomId(32) }),
    });
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), {
      error: 'account_service_error', message: '账号服务暂不可用',
    });
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('failed password login attempts trigger the persisted login backoff', async () => {
  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: adminEmail });
  const password = randomBytes(24).toString('base64url');
  store.createAccount(adminEmail, { passwordHash: await hashPassword(password) });
  const api = createAccountsApi({
    store,
    env: {
      CROSSDESK_ADMIN_EMAIL: adminEmail,
      CROSSDESK_CHALLENGE_PEPPER: challengePepper,
      CROSSDESK_REFRESH_PEPPER: refreshPepper,
    },
  });
  const server = createServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = async (path, body) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { response, body: await response.json() };
  };
  try {
    for (let attempt = 0; attempt < 5; attempt++) {
      const failure = await post('/api/auth/password-login', {
        email: adminEmail, password: `${password}-wrong-${attempt}`,
      });
      assert.equal(failure.response.status, 401);
      assert.equal(failure.body.error, 'credentials_invalid');
    }
    const blocked = await post('/api/auth/password-login', { email: adminEmail, password });
    assert.equal(blocked.response.status, 429);
    assert.equal(blocked.body.error, 'password_backoff');
  } finally {
    await new Promise(resolve => server.close(resolve));
    store.close();
  }
});
