import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify as verifySignature } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const emailPattern = /^[a-z0-9.!#$%&'*+\/?=^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const installationPattern = /^[\w-]{24}$/;
const hostIdPattern = /^\d{9}$/;
const accountErrorMarker = Symbol('account-error');

export const randomId = (bytes = 18) => randomBytes(bytes).toString('base64url');
export const digest = value => createHash('sha256').update(value).digest('base64url');

export function accountError(status, code, message) {
  return Object.assign(new Error(message), { status, code, [accountErrorMarker]: true });
}

export function isAccountError(error) {
  return Boolean(error?.[accountErrorMarker]);
}

export function normalizeEmail(value) {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (email.length > 254 || !emailPattern.test(email)) {
    throw accountError(400, 'invalid_email', '邮箱地址无效');
  }
  return email;
}

function adminEmails(env) {
  const configured = typeof env.CROSSDESK_ADMIN_EMAIL === 'string'
    ? env.CROSSDESK_ADMIN_EMAIL.trim().toLowerCase()
    : '';
  if (!configured) return [];
  if (!emailPattern.test(configured)) throw new Error('Configure exactly one valid CROSSDESK_ADMIN_EMAIL');
  return [configured];
}

function ensureEmptyDatabase(db) {
  const version = db.prepare('PRAGMA user_version').get().user_version;
  const tables = db.prepare(`SELECT name FROM sqlite_master
    WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).all();
  if (version > 0) {
    const names = new Set(tables.map(row => row.name));
    if (!['accounts', 'account_devices', 'host_device_links', 'account_sync_outbox']
      .every(name => names.has(name))) {
      throw new Error('Refusing to initialize a legacy account database. Configure a new empty database path.');
    }
    return version;
  }
  if (tables.length) {
    throw new Error('Refusing to initialize a legacy account database. Configure a new empty database path.');
  }
  return 0;
}

function verifySchema(db) {
  const tables = new Set(db.prepare(`SELECT name FROM sqlite_master
    WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).all().map(row => row.name));
  const expected = [
    'accounts', 'registration_allowlist', 'turn_access', 'account_devices',
    'host_device_links', 'account_sessions', 'auth_challenges', 'auth_email_send_events',
    'account_device_bind_challenges', 'account_sync_outbox', 'device_credentials', 'auth_request_events',
    'auth_password_failures', 'auth_account_password_failures',
    'account_device_authorization_events',
  ];
  if (expected.some(name => !tables.has(name))) {
    throw new Error('The configured account database is not an initialized CrossDesk self-hosted account database. Use a new empty database path.');
  }
  const accountColumns = new Set(db.prepare('PRAGMA table_info(accounts)').all().map(row => row.name));
  const deviceColumns = new Set(db.prepare('PRAGMA table_info(account_devices)').all().map(row => row.name));
  const linkColumns = new Set(db.prepare('PRAGMA table_info(host_device_links)').all().map(row => row.name));
  const challengeColumns = new Set(db.prepare('PRAGMA table_info(auth_challenges)').all().map(row => row.name));
  const emailEventColumns = new Set(db.prepare('PRAGMA table_info(auth_email_send_events)').all().map(row => row.name));
  if (!accountColumns.has('account_id') || !accountColumns.has('password_hash') ||
      !deviceColumns.has('installation_id') || !deviceColumns.has('authz_version') ||
      !linkColumns.has('public_key_fingerprint') || !challengeColumns.has('active') ||
      !emailEventColumns.has('purpose') || !emailEventColumns.has('status')) {
    throw new Error('The account database schema is incompatible. Use a new empty database path.');
  }
}

export function openAccountStore(file, env = {}) {
  const configuredAdmins = adminEmails(env);
  if (file !== ':memory:') {
    const directory = dirname(file);
    const existed = existsSync(directory);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (!existed || ['data', 'accounts'].includes(basename(directory))) chmodSync(directory, 0o700);
  }
  const previousUmask = process.umask(0o077);
  let db;
  try {
    db = new DatabaseSync(file);
  } finally {
    process.umask(previousUmask);
  }
  if (file !== ':memory:') chmodSync(file, 0o600);

  try {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
    const version = ensureEmptyDatabase(db);
    if (version !== 0 && version !== 3 && version !== 4 && version !== 5 && version !== 6 && version !== 7 && version !== 8) {
      throw new Error(`Account database schema version ${version} is not supported. Configure a new empty database path.`);
    }
    if (version === 0) {
      db.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE accounts (
          account_id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT,
          is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
          disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
          turn_version INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE registration_allowlist (
          email TEXT PRIMARY KEY,
          created_by TEXT REFERENCES accounts(account_id) ON DELETE SET NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE turn_access (
          account_id TEXT PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
          updated_by TEXT REFERENCES accounts(account_id) ON DELETE SET NULL,
          updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE account_devices (
          installation_id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          client_type TEXT NOT NULL CHECK (client_type IN ('desktop', 'android', 'ios', 'harmony', 'web', 'cli', 'mcp')),
          name TEXT NOT NULL,
          platform TEXT NOT NULL,
          public_key_fingerprint TEXT,
          created_at INTEGER NOT NULL,
          last_seen_at INTEGER NOT NULL,
          authz_version INTEGER NOT NULL DEFAULT 1,
          revoked_at INTEGER,
          UNIQUE (account_id, installation_id)
        ) STRICT;
        CREATE INDEX account_devices_by_account ON account_devices(account_id, revoked_at, last_seen_at DESC);
        CREATE UNIQUE INDEX account_devices_active_key ON account_devices(account_id, public_key_fingerprint)
          WHERE public_key_fingerprint IS NOT NULL AND revoked_at IS NULL;
        CREATE TABLE account_device_bind_challenges (
          challenge_id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          installation_id TEXT NOT NULL UNIQUE,
          client_type TEXT NOT NULL,
          name TEXT NOT NULL,
          platform TEXT NOT NULL,
          public_key TEXT NOT NULL,
          nonce TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 5,
          expires_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE host_device_links (
          host_device_id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          installation_id TEXT NOT NULL REFERENCES account_devices(installation_id) ON DELETE CASCADE,
          public_key_fingerprint TEXT NOT NULL,
          version INTEGER NOT NULL CHECK (version > 0),
          revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
          updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX host_device_links_by_account ON host_device_links(account_id, revoked, installation_id);
        CREATE TABLE account_sessions (
          session_id TEXT PRIMARY KEY,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          installation_id TEXT REFERENCES account_devices(installation_id) ON DELETE CASCADE,
          token_hash TEXT NOT NULL UNIQUE,
          expires_at INTEGER,
          revoked_at INTEGER,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX account_sessions_by_account ON account_sessions(account_id, expires_at);
        CREATE TABLE device_credentials (
          credential_id TEXT PRIMARY KEY,
          session_id TEXT NOT NULL UNIQUE REFERENCES account_sessions(session_id) ON DELETE CASCADE,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          installation_id TEXT REFERENCES account_devices(installation_id) ON DELETE CASCADE,
          current_token_hash TEXT NOT NULL UNIQUE,
          previous_token_hash TEXT,
          previous_token_until INTEGER,
          generation INTEGER NOT NULL DEFAULT 0,
          authz_version INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER NOT NULL,
          revoked_at INTEGER
        ) STRICT;
        CREATE INDEX device_credentials_by_installation ON device_credentials(installation_id, revoked_at);
        CREATE TABLE auth_challenges (
          challenge_id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          purpose TEXT NOT NULL CHECK (purpose IN ('register', 'password-login', 'password-reset')),
          proof_hash TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 5,
          expires_at INTEGER NOT NULL,
          active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
          consumed_at INTEGER,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX auth_challenges_by_email ON auth_challenges(email, purpose, expires_at);
        CREATE TABLE auth_email_send_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT NOT NULL,
          source_ip TEXT NOT NULL,
          purpose TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'suppressed', 'failed', 'abandoned')),
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX auth_email_send_events_by_email ON auth_email_send_events(email, created_at);
        CREATE INDEX auth_email_send_events_by_ip ON auth_email_send_events(source_ip, created_at);
        CREATE INDEX auth_email_send_events_by_pair ON auth_email_send_events(email, source_ip, created_at);
        CREATE INDEX auth_email_send_events_by_purpose ON auth_email_send_events(email, purpose, created_at);
        CREATE INDEX auth_email_send_events_by_created ON auth_email_send_events(created_at);
        CREATE TABLE auth_request_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          source_ip TEXT NOT NULL,
          purpose TEXT NOT NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX auth_request_events_by_ip ON auth_request_events(source_ip, purpose, created_at);
        CREATE TABLE auth_password_failures (
          email TEXT NOT NULL,
          source_ip TEXT NOT NULL,
          failures INTEGER NOT NULL,
          blocked_until INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          PRIMARY KEY (email, source_ip)
        ) STRICT;
        CREATE TABLE auth_account_password_failures (
          email TEXT PRIMARY KEY,
          failures INTEGER NOT NULL,
          blocked_until INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE account_device_authorization_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          account_id TEXT NOT NULL,
          installation_id TEXT NOT NULL,
          authz_version INTEGER NOT NULL,
          event_type TEXT NOT NULL CHECK (event_type IN ('revoked', 'restored')),
          reason TEXT NOT NULL CHECK (reason IN ('device_removed', 'password_reset', 'account_disabled', 'device_rebound')),
          created_at INTEGER NOT NULL,
          UNIQUE (installation_id, authz_version)
        ) STRICT;
        CREATE INDEX account_device_events_by_account ON account_device_authorization_events(account_id, event_id);
        CREATE TABLE account_sync_outbox (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL CHECK (event_type IN ('host_link', 'turn_access', 'installation')),
          aggregate_id TEXT NOT NULL,
          version INTEGER NOT NULL,
          payload_json TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          last_status INTEGER,
          created_at INTEGER NOT NULL,
          delivered_at INTEGER,
          UNIQUE (event_type, aggregate_id, version)
        ) STRICT;
        PRAGMA user_version = 8;
        COMMIT;
      `);
    } else if (version === 4) {
      db.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE device_credentials (
          credential_id TEXT PRIMARY KEY,
          session_id TEXT NOT NULL UNIQUE REFERENCES account_sessions(session_id) ON DELETE CASCADE,
          account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
          installation_id TEXT REFERENCES account_devices(installation_id) ON DELETE CASCADE,
          current_token_hash TEXT NOT NULL UNIQUE,
          previous_token_hash TEXT,
          previous_token_until INTEGER,
          generation INTEGER NOT NULL DEFAULT 0,
          authz_version INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER NOT NULL,
          revoked_at INTEGER
        ) STRICT;
        CREATE INDEX device_credentials_by_installation ON device_credentials(installation_id, revoked_at);
        ALTER TABLE auth_challenges ADD COLUMN active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1));
        ALTER TABLE auth_email_send_events ADD COLUMN purpose TEXT NOT NULL DEFAULT 'legacy';
        ALTER TABLE auth_email_send_events ADD COLUMN status TEXT NOT NULL DEFAULT 'delivered';
        CREATE INDEX auth_email_send_events_by_pair ON auth_email_send_events(email, source_ip, created_at);
        CREATE INDEX auth_email_send_events_by_purpose ON auth_email_send_events(email, purpose, created_at);
        CREATE TABLE auth_request_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          source_ip TEXT NOT NULL,
          purpose TEXT NOT NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX auth_request_events_by_ip ON auth_request_events(source_ip, purpose, created_at);
        CREATE TABLE auth_password_failures (
          email TEXT NOT NULL,
          source_ip TEXT NOT NULL,
          failures INTEGER NOT NULL,
          blocked_until INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          PRIMARY KEY (email, source_ip)
        ) STRICT;
        CREATE TABLE auth_account_password_failures (
          email TEXT PRIMARY KEY,
          failures INTEGER NOT NULL,
          blocked_until INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE account_device_authorization_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          account_id TEXT NOT NULL,
          installation_id TEXT NOT NULL,
          authz_version INTEGER NOT NULL,
          event_type TEXT NOT NULL CHECK (event_type IN ('revoked', 'restored')),
          reason TEXT NOT NULL CHECK (reason IN ('device_removed', 'password_reset', 'account_disabled', 'device_rebound')),
          created_at INTEGER NOT NULL,
          UNIQUE (installation_id, authz_version)
        ) STRICT;
        CREATE INDEX account_device_events_by_account ON account_device_authorization_events(account_id, event_id);
        UPDATE account_sessions SET expires_at = created_at + 900000 WHERE expires_at IS NULL;
        PRAGMA user_version = 7;
        COMMIT;
      `);
    } else if (version === 5) {
      db.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE auth_account_password_failures (
          email TEXT PRIMARY KEY,
          failures INTEGER NOT NULL,
          blocked_until INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        ) STRICT;
        PRAGMA user_version = 7;
        COMMIT;
      `);
    } else if (version === 6) {
      db.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE account_device_authorization_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          account_id TEXT NOT NULL,
          installation_id TEXT NOT NULL,
          authz_version INTEGER NOT NULL,
          event_type TEXT NOT NULL CHECK (event_type IN ('revoked', 'restored')),
          reason TEXT NOT NULL CHECK (reason IN ('device_removed', 'password_reset', 'account_disabled', 'device_rebound')),
          created_at INTEGER NOT NULL,
          UNIQUE (installation_id, authz_version)
        ) STRICT;
        CREATE INDEX account_device_events_by_account ON account_device_authorization_events(account_id, event_id);
        PRAGMA user_version = 7;
        COMMIT;
      `);
    } else if (version === 3) {
      throw new Error('Account database schema version 3 must first be upgraded by the phase 0 account service, then reopened for phase 1 migration.');
    }
    if (db.prepare('PRAGMA user_version').get().user_version === 7) {
      db.exec(`
        BEGIN IMMEDIATE;
        ALTER TABLE account_sync_outbox RENAME TO account_sync_outbox_v7;
        CREATE TABLE account_sync_outbox (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL CHECK (event_type IN ('host_link', 'turn_access', 'installation')),
          aggregate_id TEXT NOT NULL,
          version INTEGER NOT NULL,
          payload_json TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          last_status INTEGER,
          created_at INTEGER NOT NULL,
          delivered_at INTEGER,
          UNIQUE (event_type, aggregate_id, version)
        ) STRICT;
        INSERT INTO account_sync_outbox
          (event_id, event_type, aggregate_id, version, payload_json, attempts, last_status, created_at, delivered_at)
        SELECT event_id, event_type, aggregate_id, version, payload_json, attempts, last_status, created_at, delivered_at
        FROM account_sync_outbox_v7;
        DROP TABLE account_sync_outbox_v7;
        PRAGMA user_version = 8;
        COMMIT;
      `);
    }
    verifySchema(db);
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    db.close();
    throw error;
  }

  if (file !== ':memory:') {
    for (const suffix of ['-wal', '-shm']) {
      try { chmodSync(file + suffix, 0o600); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
  }

  const account = db.prepare('SELECT account_id, email, is_admin, disabled, turn_version, created_at FROM accounts WHERE account_id = ?');
  const accountByEmail = db.prepare('SELECT account_id, email, password_hash, is_admin, disabled, turn_version, created_at FROM accounts WHERE email = ?');
  const install = db.prepare(`SELECT installation_id, account_id, client_type, name, platform,
    public_key_fingerprint, created_at, last_seen_at, authz_version, revoked_at
    FROM account_devices WHERE installation_id = ?`);
  const tokenSession = db.prepare(`SELECT s.session_id, s.account_id, s.installation_id, s.expires_at,
    a.email, a.is_admin, a.disabled FROM account_sessions s JOIN accounts a USING (account_id)
    WHERE s.token_hash = ? AND s.expires_at > ? AND s.revoked_at IS NULL`);
  const insertOutbox = db.prepare(`INSERT INTO account_sync_outbox
    (event_type, aggregate_id, version, payload_json, created_at) VALUES (?, ?, ?, ?, ?)`);
  const insertInstallationOutbox = db.prepare(`INSERT OR IGNORE INTO account_sync_outbox
    (event_type, aggregate_id, version, payload_json, created_at) VALUES ('installation', ?, ?, ?, ?)`);
  const publicKeyPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const createChallengeRow = db.prepare(`INSERT INTO auth_challenges
    (challenge_id, email, purpose, proof_hash, attempts, expires_at, active, created_at)
    VALUES (?, ?, ?, ?, 5, ?, 0, ?)`);

  function enqueueHostLink(accountId, installationId, hostDeviceId,
                           publicKeyFingerprint, version, active, now) {
    const payload = {
      account_id: accountId,
      installation_id: installationId,
      host_device_id: hostDeviceId,
      public_key_fingerprint: publicKeyFingerprint,
      version,
      revoked: !active,
    };
    insertOutbox.run('host_link', hostDeviceId, version, JSON.stringify(payload), now);
  }

  function enqueueTurnAccess(accountId, version, enabled, now) {
    insertOutbox.run('turn_access', accountId, version,
      JSON.stringify({ account_id: accountId, version, allowed: enabled }), now);
  }

  function enqueueAccountInstallation(accountId, installationId, publicKeyFingerprint,
                                      version, revoked, clientType, now) {
    if (typeof publicKeyFingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(publicKeyFingerprint)) return;
    const payload = {
      account_id: accountId,
      installation_id: installationId,
      public_key_fingerprint: publicKeyFingerprint,
      version,
      revoked,
      client_type: clientType,
    };
    insertInstallationOutbox.run(installationId, version, JSON.stringify(payload), now);
  }

  function recordDeviceAuthorizationEvent(accountId, installationId, version, eventType, reason, now) {
    db.prepare(`INSERT INTO account_device_authorization_events
      (account_id, installation_id, authz_version, event_type, reason, created_at)
      VALUES (?, ?, ?, ?, ?, ?)`).run(accountId, installationId, version, eventType, reason, now);
  }

  function reconcileConfiguredAdmin(now = Date.now()) {
    const rows = db.prepare(`SELECT accounts.account_id, accounts.email, accounts.is_admin,
      accounts.turn_version, EXISTS(SELECT 1 FROM turn_access WHERE turn_access.account_id=accounts.account_id) AS explicit_turn
      FROM accounts`).all();
    const adminEmail = configuredAdmins[0] ?? '';
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const row of rows) {
        const shouldBeAdmin = row.email === adminEmail;
        if (Boolean(row.is_admin) === shouldBeAdmin) continue;
        const hadTurn = Boolean(row.is_admin || row.explicit_turn);
        const hasTurn = Boolean(shouldBeAdmin || row.explicit_turn);
        const version = row.turn_version + (hadTurn === hasTurn ? 0 : 1);
        db.prepare('UPDATE accounts SET is_admin = ?, turn_version = ? WHERE account_id = ?')
          .run(shouldBeAdmin ? 1 : 0, version, row.account_id);
        if (hadTurn !== hasTurn) enqueueTurnAccess(row.account_id, version, hasTurn, now);
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  reconcileConfiguredAdmin();

  function requireActiveInstallation(accountId, installationId) {
    const row = install.get(installationId);
    if (!row || row.account_id !== accountId || row.revoked_at !== null) {
      throw accountError(404, 'installation_not_found', '账号安装实例不存在');
    }
    return row;
  }

  for (const device of db.prepare(`SELECT installation_id, account_id, client_type,
      public_key_fingerprint, authz_version, revoked_at, last_seen_at FROM account_devices`).all()) {
    enqueueAccountInstallation(device.account_id, device.installation_id,
      device.public_key_fingerprint, device.authz_version, device.revoked_at !== null,
      device.client_type, device.last_seen_at);
  }

  return {
    createAccount(emailValue, { passwordHash = null, now = Date.now() } = {}) {
      const email = normalizeEmail(emailValue);
      const configuredAdmin = configuredAdmins.includes(email);
      const accountId = randomId(18);
      db.exec('BEGIN IMMEDIATE');
      try {
        const allowed = configuredAdmin || db.prepare('SELECT 1 FROM registration_allowlist WHERE email = ?').get(email);
        if (!allowed) throw accountError(403, 'registration_not_allowed', '此邮箱未获得注册授权');
        db.prepare(`INSERT INTO accounts (account_id, email, password_hash, is_admin, turn_version, created_at)
          VALUES (?, ?, ?, ?, 1, ?)`).run(accountId, email, passwordHash, configuredAdmin ? 1 : 0, now);
        enqueueTurnAccess(accountId, 1, configuredAdmin, now);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
          throw accountError(409, 'account_exists', '此邮箱已注册');
        }
        throw error;
      }
      return account.get(accountId);
    },
    findAccountByEmail(emailValue) { return accountByEmail.get(normalizeEmail(emailValue)) ?? null; },
    createAuthChallenge({ challengeId, email, purpose, proofHash, expiresAt, now = Date.now() }) {
      const address = normalizeEmail(email);
      db.prepare('DELETE FROM auth_challenges WHERE expires_at <= ? OR consumed_at IS NOT NULL').run(now);
      createChallengeRow.run(challengeId, address, purpose, proofHash, expiresAt, now);
    },
    activateAuthChallenge(challengeId) {
      db.prepare('UPDATE auth_challenges SET active = 1 WHERE challenge_id = ? AND consumed_at IS NULL')
        .run(challengeId);
    },
    deleteAuthChallenge(challengeId) {
      db.prepare('DELETE FROM auth_challenges WHERE challenge_id = ?').run(challengeId);
    },
    reserveEmailSend(emailValue, sourceIp = '', purpose = 'register', now = Date.now()) {
      if (typeof purpose === 'number') {
        now = purpose;
        purpose = 'register';
      }
      const email = normalizeEmail(emailValue);
      const ip = typeof sourceIp === 'string' ? sourceIp.slice(0, 64) : '';
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare(`UPDATE auth_email_send_events SET status = 'abandoned'
          WHERE status = 'pending' AND created_at <= ?`).run(now - 2 * 60_000);
        const recentSend = db.prepare(`SELECT MAX(created_at) AS last_email_send
          FROM auth_email_send_events
          WHERE email = ? AND status IN ('pending', 'delivered', 'failed', 'suppressed')
            AND created_at > ?`).get(email, now - 60_000);
        if (recentSend.last_email_send !== null) {
          throw accountError(429, 'email_cooldown', '请等待 60 秒后重试');
        }
        db.prepare(`DELETE FROM auth_email_send_events WHERE created_at <= ?`).run(now - 24 * 60 * 60_000);
        const event = db.prepare(`INSERT INTO auth_email_send_events (email, source_ip, purpose, status, created_at)
          VALUES (?, ?, ?, 'pending', ?)`).run(email, ip, purpose, now);
        db.exec('COMMIT');
        return Number(event.lastInsertRowid);
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    finishEmailSend(eventId, status) {
      if (!['delivered', 'suppressed', 'failed', 'abandoned'].includes(status)) {
        throw new Error('Invalid email send status');
      }
      db.prepare(`UPDATE auth_email_send_events SET status = ? WHERE event_id = ? AND status = 'pending'`)
        .run(status, eventId);
    },
    limitAuthRequest(sourceIp, purpose, limit, windowMs = 60_000, now = Date.now()) {
      const ip = typeof sourceIp === 'string' && sourceIp ? sourceIp.slice(0, 64) : 'unknown';
      const start = now - windowMs;
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('DELETE FROM auth_request_events WHERE created_at <= ?').run(now - 24 * 60 * 60_000);
        const count = db.prepare(`SELECT COUNT(*) AS total FROM auth_request_events
          WHERE source_ip = ? AND purpose = ? AND created_at > ?`).get(ip, purpose, start).total;
        if (count >= limit) throw accountError(429, 'request_rate_limit', '请求过于频繁，请稍后重试');
        db.prepare('INSERT INTO auth_request_events (source_ip, purpose, created_at) VALUES (?, ?, ?)')
          .run(ip, purpose, now);
        db.exec('COMMIT');
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    checkPasswordFailure(emailValue, sourceIp = '', now = Date.now()) {
      const email = normalizeEmail(emailValue);
      const ip = typeof sourceIp === 'string' && sourceIp ? sourceIp.slice(0, 64) : 'unknown';
      const row = db.prepare(`SELECT failures, blocked_until FROM auth_password_failures
        WHERE email = ? AND source_ip = ?`).get(email, ip);
      const accountFailures = db.prepare(`SELECT failures, blocked_until, updated_at FROM auth_account_password_failures
        WHERE email = ?`).get(email);
      if (row?.blocked_until > now || (accountFailures?.failures > 0 &&
          accountFailures.updated_at > now - 60 * 60_000 &&
          accountFailures.blocked_until > now)) {
        throw accountError(429, 'password_backoff', '登录失败次数过多，请稍后重试');
      }
    },
    recordPasswordFailure(emailValue, sourceIp = '', now = Date.now()) {
      const email = normalizeEmail(emailValue);
      const ip = typeof sourceIp === 'string' && sourceIp ? sourceIp.slice(0, 64) : 'unknown';
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('DELETE FROM auth_password_failures WHERE updated_at <= ?').run(now - 30 * 24 * 60 * 60_000);
        const currentAccount = db.prepare(`SELECT failures, updated_at FROM auth_account_password_failures
          WHERE email = ?`).get(email);
        const current = db.prepare(`SELECT failures, updated_at FROM auth_password_failures
          WHERE email = ? AND source_ip = ?`).get(email, ip);
        const failures = current && current.updated_at > now - 60 * 60_000
          ? current.failures + 1
          : 1;
        const blockedUntil = failures >= 5
          ? now + Math.min(15 * 60_000, 15_000 * 2 ** Math.min(6, failures - 5))
          : 0;
        const accountFailures = currentAccount && currentAccount.updated_at > now - 60 * 60_000
          ? currentAccount.failures + 1
          : 1;
        const accountBlockedUntil = accountFailures >= 10
          ? now + Math.min(15 * 60_000, 30_000 * 2 ** Math.min(5, accountFailures - 10))
          : 0;
        db.prepare(`INSERT INTO auth_password_failures (email, source_ip, failures, blocked_until, updated_at)
          VALUES (?, ?, ?, ?, ?) ON CONFLICT(email, source_ip) DO UPDATE SET
            failures = excluded.failures, blocked_until = excluded.blocked_until,
            updated_at = excluded.updated_at`).run(email, ip, failures, blockedUntil, now);
        db.prepare(`INSERT INTO auth_account_password_failures (email, failures, blocked_until, updated_at)
          VALUES (?, ?, ?, ?) ON CONFLICT(email) DO UPDATE SET
            failures = excluded.failures, blocked_until = excluded.blocked_until,
            updated_at = excluded.updated_at`).run(email, accountFailures, accountBlockedUntil, now);
        db.exec('COMMIT');
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    clearPasswordFailures(emailValue, sourceIp = '') {
      const email = normalizeEmail(emailValue);
      const ip = typeof sourceIp === 'string' && sourceIp ? sourceIp.slice(0, 64) : 'unknown';
      db.prepare('DELETE FROM auth_password_failures WHERE email = ? AND source_ip = ?').run(email, ip);
      db.prepare(`UPDATE auth_account_password_failures SET failures = 0, blocked_until = 0, updated_at = ?
        WHERE email = ?`).run(Date.now(), email);
    },
    isRegistrationAllowed(emailValue) {
      const email = normalizeEmail(emailValue);
      return configuredAdmins.includes(email) ||
        Boolean(db.prepare('SELECT 1 FROM registration_allowlist WHERE email = ?').get(email));
    },
    challengeAccountEmail(challengeId, purpose) {
      if (typeof challengeId !== 'string' || !/^[\w-]{43}$/.test(challengeId)) return null;
      return db.prepare(`SELECT email FROM auth_challenges WHERE challenge_id = ? AND purpose = ?
        AND active = 1 AND consumed_at IS NULL AND expires_at > ?`)
        .get(challengeId, purpose, Date.now())?.email ?? null;
    },
    verifyAuthChallenge(challengeId, purpose, proofHash, now = Date.now()) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = db.prepare(`SELECT challenge_id, email, purpose, proof_hash, attempts, expires_at, active, consumed_at
          FROM auth_challenges WHERE challenge_id = ?`).get(challengeId);
        if (!row || row.purpose !== purpose || row.consumed_at !== null ||
            !row.active || row.expires_at <= now || row.attempts <= 0) {
          db.exec('COMMIT');
          return { valid: false };
        }
        const actual = Buffer.from(row.proof_hash, 'base64url');
        const expected = Buffer.from(proofHash, 'base64url');
        const matches = actual.length === expected.length && timingSafeEqual(actual, expected);
        if (!matches) {
          db.prepare('UPDATE auth_challenges SET attempts = attempts - 1 WHERE challenge_id = ?')
            .run(challengeId);
          db.exec('COMMIT');
          return { valid: false };
        }
        const consumed = db.prepare(`UPDATE auth_challenges SET consumed_at = ?
          WHERE challenge_id = ? AND consumed_at IS NULL AND attempts > 0`).run(now, challengeId);
        db.exec('COMMIT');
        return consumed.changes === 1 ? { valid: true, email: row.email } : { valid: false };
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    resetPassword(emailValue, passwordHash, now = Date.now()) {
      const user = accountByEmail.get(normalizeEmail(emailValue));
      if (!user || user.disabled) throw accountError(404, 'account_not_found', '账号不存在');
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('UPDATE accounts SET password_hash = ? WHERE account_id = ?')
          .run(passwordHash, user.account_id);
        db.prepare(`UPDATE account_sessions SET revoked_at = ?
          WHERE account_id = ? AND revoked_at IS NULL`).run(now, user.account_id);
        db.prepare(`UPDATE device_credentials SET revoked_at = ?, authz_version = authz_version + 1
          WHERE account_id = ? AND revoked_at IS NULL`).run(now, user.account_id);
        const installations = db.prepare(`SELECT installation_id, authz_version FROM account_devices
          WHERE account_id = ? AND revoked_at IS NULL`).all(user.account_id);
        for (const item of installations) {
          const authzVersion = item.authz_version + 1;
          db.prepare(`UPDATE account_devices SET revoked_at = ?, authz_version = authz_version + 1
            WHERE installation_id = ?`).run(now, item.installation_id);
          const installation = install.get(item.installation_id);
          enqueueAccountInstallation(user.account_id, item.installation_id,
            installation.public_key_fingerprint, authzVersion, true,
            installation.client_type, now);
          recordDeviceAuthorizationEvent(user.account_id, item.installation_id,
            authzVersion, 'revoked', 'password_reset', now);
          const links = db.prepare(`SELECT host_device_id, version FROM host_device_links
            WHERE installation_id = ? AND revoked = 0`).all(item.installation_id);
          for (const link of links) {
            const version = link.version + 1;
            db.prepare(`UPDATE host_device_links SET version = ?, revoked = 1, updated_at = ?
              WHERE host_device_id = ? AND version = ?`).run(version, now, link.host_device_id, link.version);
            enqueueHostLink(user.account_id, item.installation_id, link.host_device_id,
              installation.public_key_fingerprint, version, false, now);
          }
        }
        if (this.hasTurnAccess(user.account_id) && !user.is_admin) {
          const version = user.turn_version + 1;
          db.prepare('DELETE FROM turn_access WHERE account_id = ?').run(user.account_id);
          db.prepare('UPDATE accounts SET turn_version = ? WHERE account_id = ?').run(version, user.account_id);
          enqueueTurnAccess(user.account_id, version, false, now);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return user.account_id;
    },
    account(accountId) { return account.get(accountId) ?? null; },
    accounts({ limit = 50, offset = 0 } = {}) {
      const safeLimit = Math.max(1, Math.min(100, Math.trunc(limit)));
      const safeOffset = Math.max(0, Math.trunc(offset));
      const accounts = db.prepare(`SELECT a.account_id AS accountId, a.email, a.is_admin AS isAdmin,
        a.disabled, a.created_at AS createdAt,
        (SELECT COUNT(*) FROM account_devices d WHERE d.account_id = a.account_id AND d.revoked_at IS NULL) AS installationCount,
        (a.is_admin OR EXISTS(SELECT 1 FROM turn_access t WHERE t.account_id = a.account_id)) AS turnAccess
        FROM accounts a ORDER BY a.created_at DESC, a.account_id DESC LIMIT ? OFFSET ?`).all(safeLimit, safeOffset);
      const total = db.prepare('SELECT COUNT(*) AS total FROM accounts').get().total;
      return { accounts, total };
    },
    allowRegistration(emailValue, actorAccountId, now = Date.now()) {
      const email = normalizeEmail(emailValue);
      if (configuredAdmins.includes(email)) return false;
      return db.prepare(`INSERT OR IGNORE INTO registration_allowlist (email, created_by, created_at)
        VALUES (?, ?, ?)`).run(email, actorAccountId, now).changes > 0;
    },
    removeRegistration(emailValue) {
      const email = normalizeEmail(emailValue);
      if (configuredAdmins.includes(email)) throw accountError(400, 'admin_allowlist_protected', '管理员邮箱始终可以注册');
      return db.prepare('DELETE FROM registration_allowlist WHERE email = ?').run(email).changes > 0;
    },
    registrationEmails() {
      return db.prepare('SELECT email, created_at AS createdAt FROM registration_allowlist ORDER BY email').all();
    },
    hasTurnAccess(accountId) {
      const user = account.get(accountId);
      if (!user || user.disabled) return false;
      return Boolean(user.is_admin || db.prepare('SELECT 1 FROM turn_access WHERE account_id = ?').get(accountId));
    },
    setTurnAccess(accountId, enabled, actorAccountId, now = Date.now()) {
      const user = account.get(accountId);
      if (!user || user.disabled) throw accountError(404, 'account_not_found', '账号不存在');
      if (user.is_admin) throw accountError(400, 'admin_turn_access_fixed', '管理员账号默认拥有 TURN 权限');
      const current = this.hasTurnAccess(accountId);
      if (current === enabled) return current;
      const version = user.turn_version + 1;
      db.exec('BEGIN IMMEDIATE');
      try {
        if (enabled) {
          db.prepare(`INSERT INTO turn_access (account_id, updated_by, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
            .run(accountId, actorAccountId, now);
        } else {
          db.prepare('DELETE FROM turn_access WHERE account_id = ?').run(accountId);
        }
        db.prepare('UPDATE accounts SET turn_version = ? WHERE account_id = ?').run(version, accountId);
        enqueueTurnAccess(accountId, version, enabled, now);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return this.hasTurnAccess(accountId);
    },
    disableAccount(accountId) {
      const user = account.get(accountId);
      if (!user) throw accountError(404, 'account_not_found', '账号不存在');
      if (user.is_admin) throw accountError(400, 'admin_disable_protected', '不能禁用管理员账号');
      const now = Date.now();
      const hadTurnAccess = this.hasTurnAccess(accountId);
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('UPDATE accounts SET disabled = 1 WHERE account_id = ?').run(accountId);
        db.prepare('UPDATE account_sessions SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL').run(now, accountId);
        db.prepare(`UPDATE device_credentials SET revoked_at = ?, authz_version = authz_version + 1
          WHERE account_id = ? AND revoked_at IS NULL`).run(now, accountId);
        const installations = db.prepare(`SELECT installation_id, authz_version FROM account_devices
          WHERE account_id = ? AND revoked_at IS NULL`).all(accountId);
        for (const item of installations) {
          const authzVersion = item.authz_version + 1;
          db.prepare(`UPDATE account_devices SET revoked_at = ?, authz_version = authz_version + 1
            WHERE installation_id = ?`).run(now, item.installation_id);
          const installation = install.get(item.installation_id);
          enqueueAccountInstallation(accountId, item.installation_id,
            installation.public_key_fingerprint, authzVersion, true,
            installation.client_type, now);
          recordDeviceAuthorizationEvent(accountId, item.installation_id,
            authzVersion, 'revoked', 'account_disabled', now);
          const links = db.prepare(`SELECT host_device_id, version FROM host_device_links
            WHERE installation_id = ? AND revoked = 0`).all(item.installation_id);
          for (const link of links) {
            const version = link.version + 1;
            db.prepare(`UPDATE host_device_links SET version = ?, revoked = 1, updated_at = ?
              WHERE host_device_id = ?`).run(version, now, link.host_device_id);
            enqueueHostLink(accountId, item.installation_id, link.host_device_id,
              installation.public_key_fingerprint, version, false, now);
          }
        }
        if (hadTurnAccess) {
          db.prepare('DELETE FROM turn_access WHERE account_id = ?').run(accountId);
          const version = user.turn_version + 1;
          db.prepare('UPDATE accounts SET turn_version = ? WHERE account_id = ?').run(version, accountId);
          enqueueTurnAccess(accountId, version, false, now);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    createSession(accountId, installationId = null, expiresAt = null, now = Date.now()) {
      const user = account.get(accountId);
      if (!user || user.disabled) throw accountError(401, 'account_unavailable', '账号不可用');
      if (installationId) requireActiveInstallation(accountId, installationId);
      const token = randomId(32);
      const sessionId = randomId(18);
      const expiry = Number.isSafeInteger(expiresAt) && expiresAt > now ? expiresAt : now + 15 * 60_000;
      db.prepare(`INSERT INTO account_sessions
        (session_id, account_id, installation_id, token_hash, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?)`).run(sessionId, accountId, installationId, digest(token), expiry, now);
      return { token, sessionId, expiresAt: expiry, user };
    },
    createDeviceCredential(sessionId, pepper, now = Date.now()) {
      if (typeof pepper !== 'string' || pepper.length < 32) {
        throw accountError(503, 'refresh_not_configured', '设备续期服务尚未配置');
      }
      const session = db.prepare(`SELECT s.account_id, s.installation_id, s.revoked_at, d.authz_version
        FROM account_sessions s LEFT JOIN account_devices d ON d.installation_id = s.installation_id
        WHERE s.session_id = ?`).get(sessionId);
      if (!session || session.revoked_at !== null ||
          (session.installation_id && session.authz_version === undefined)) {
        throw accountError(401, 'session_unavailable', '登录会话已失效');
      }
      const refreshToken = randomId(32);
      const credentialId = randomId(18);
      const tokenHash = createHmac('sha256', pepper).update(`refresh:${refreshToken}`).digest('base64url');
      db.prepare(`INSERT INTO device_credentials
        (credential_id, session_id, account_id, installation_id, current_token_hash,
         authz_version, created_at, last_used_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(credentialId, sessionId, session.account_id, session.installation_id,
          tokenHash, session.authz_version ?? 0, now, now);
      return refreshToken;
    },
    createAuthenticatedSession(accountId, pepper, installationId = null, now = Date.now()) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const session = this.createSession(accountId, installationId, now + 15 * 60_000, now);
        const refreshToken = this.createDeviceCredential(session.sessionId, pepper, now);
        db.exec('COMMIT');
        return { ...session, refreshToken };
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    refreshSession(refreshToken, pepper, now = Date.now()) {
      if (typeof refreshToken !== 'string' || !/^[\w-]{43}$/.test(refreshToken) ||
          typeof pepper !== 'string' || pepper.length < 32) {
        throw accountError(401, 'refresh_invalid', '设备授权已失效，请重新登录');
      }
      const presentedHash = createHmac('sha256', pepper).update(`refresh:${refreshToken}`).digest('base64url');
      db.exec('BEGIN IMMEDIATE');
      try {
        const credential = db.prepare(`SELECT c.credential_id, c.session_id, c.account_id, c.installation_id,
            c.current_token_hash, c.previous_token_hash, c.previous_token_until, c.generation, c.authz_version,
            c.revoked_at AS credential_revoked_at, s.revoked_at AS session_revoked_at,
            s.expires_at, a.email, a.is_admin, a.disabled, d.authz_version AS device_authz_version,
            d.revoked_at AS device_revoked_at
          FROM device_credentials c
          JOIN account_sessions s ON s.session_id = c.session_id
          JOIN accounts a ON a.account_id = c.account_id
          LEFT JOIN account_devices d ON d.installation_id = c.installation_id
          WHERE c.current_token_hash = ? OR c.previous_token_hash = ?`).get(presentedHash, presentedHash);
        if (!credential || credential.credential_revoked_at !== null || credential.session_revoked_at !== null ||
            credential.disabled || (credential.installation_id &&
              (credential.device_revoked_at !== null || credential.device_authz_version !== credential.authz_version))) {
          throw accountError(401, 'refresh_revoked', '设备授权已失效，请重新登录');
        }
        const isCurrent = credential.current_token_hash === presentedHash;
        if (!isCurrent && (credential.previous_token_hash !== presentedHash ||
            credential.previous_token_until <= now)) {
          throw accountError(401, 'refresh_replayed', '设备授权已失效，请重新登录');
        }
        const generation = isCurrent ? credential.generation + 1 : credential.generation;
        const nextRefreshToken = createHmac('sha256', pepper)
          .update(`rotate:${credential.credential_id}:${generation}:${refreshToken}`).digest('base64url');
        const accessToken = createHmac('sha256', pepper)
          .update(`access:${credential.credential_id}:${generation}:${nextRefreshToken}`).digest('base64url');
        if (isCurrent) {
          const nextHash = createHmac('sha256', pepper).update(`refresh:${nextRefreshToken}`).digest('base64url');
          const accessExpiresAt = now + 15 * 60_000;
          const updated = db.prepare(`UPDATE device_credentials SET previous_token_hash = current_token_hash,
              previous_token_until = ?, current_token_hash = ?, generation = ?, last_used_at = ?
            WHERE credential_id = ? AND current_token_hash = ? AND revoked_at IS NULL`)
            .run(now + 30_000, nextHash, generation, now, credential.credential_id, presentedHash);
          if (updated.changes !== 1) throw accountError(401, 'refresh_replayed', '设备授权已失效，请重新登录');
          const updatedSession = db.prepare(`UPDATE account_sessions SET token_hash = ?, expires_at = ?
            WHERE session_id = ? AND revoked_at IS NULL`)
            .run(digest(accessToken), accessExpiresAt, credential.session_id);
          if (updatedSession.changes !== 1) throw accountError(401, 'refresh_revoked', '设备授权已失效，请重新登录');
          db.exec('COMMIT');
          return {
            user: { id: credential.account_id, email: credential.email, admin: Boolean(credential.is_admin) },
            accessToken, refreshToken: nextRefreshToken, expiresAt: accessExpiresAt,
            installationId: credential.installation_id,
          };
        }
        db.exec('COMMIT');
        return {
          user: { id: credential.account_id, email: credential.email, admin: Boolean(credential.is_admin) },
          accessToken, refreshToken: nextRefreshToken, expiresAt: credential.expires_at,
          installationId: credential.installation_id,
        };
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    authenticate(token, now = Date.now()) {
      if (typeof token !== 'string' || !/^[\w-]{43}$/.test(token)) return null;
      const session = tokenSession.get(digest(token), now);
      if (!session || session.disabled) return null;
      if (session.installation_id) {
        const device = install.get(session.installation_id);
        if (!device || device.revoked_at !== null) return null;
      }
      return {
        id: session.account_id,
        email: session.email,
        admin: Boolean(session.is_admin),
        sessionId: session.session_id,
        installationId: session.installation_id,
        expiresAt: session.expires_at,
      };
    },
    logout(user, now = Date.now()) {
      const changed = db.prepare(`UPDATE account_sessions SET revoked_at = ?
        WHERE account_id = ? AND session_id = ? AND revoked_at IS NULL`)
        .run(now, user.id, user.sessionId).changes === 1;
      if (changed) db.prepare(`UPDATE device_credentials SET revoked_at = ?, authz_version = authz_version + 1
        WHERE session_id = ? AND revoked_at IS NULL`).run(now, user.sessionId);
      return changed;
    },
    createInstallationChallenge(accountId, { clientType, name, platform, publicKey }, now = Date.now()) {
      const user = account.get(accountId);
      if (!user || user.disabled) throw accountError(401, 'account_unavailable', '账号不可用');
      const validTypes = ['desktop', 'android', 'ios', 'harmony', 'web', 'cli', 'mcp'];
      if (!validTypes.includes(clientType) || typeof name !== 'string' || typeof platform !== 'string' ||
          typeof publicKey !== 'string' || !/^[0-9a-f]{64}$/.test(publicKey)) {
        throw accountError(400, 'invalid_installation', '客户端安装信息或公钥无效');
      }
      const fingerprint = createHash('sha256').update(Buffer.from(publicKey, 'hex')).digest('hex');
      const keyOwner = db.prepare(`SELECT installation_id, account_id FROM account_devices
        WHERE public_key_fingerprint = ? ORDER BY (revoked_at IS NULL) DESC LIMIT 1`).get(fingerprint);
      if (keyOwner && keyOwner.account_id !== accountId) {
        throw accountError(409, 'installation_key_already_bound', '此安装公钥已绑定到其他账号');
      }
      const installationId = keyOwner?.installation_id ?? randomId(18);
      const challengeId = randomId(32);
      const nonce = randomId(32);
      const cleanName = name.trim().slice(0, 96) || clientType;
      const cleanPlatform = platform.trim().slice(0, 48) || clientType;
      const transcript = JSON.stringify([
        'crossdesk.account-installation.v1', accountId, installationId,
        clientType, cleanName, cleanPlatform, publicKey, nonce,
      ]);
      db.prepare('DELETE FROM account_device_bind_challenges WHERE expires_at <= ?').run(now);
      db.prepare('DELETE FROM account_device_bind_challenges WHERE installation_id = ?').run(installationId);
      const pending = db.prepare(`SELECT COUNT(*) AS total FROM account_device_bind_challenges
        WHERE account_id = ? AND expires_at > ?`).get(accountId, now).total;
      if (pending >= 10) throw accountError(429, 'installation_challenge_limit', '安装设备请求过多，请稍后重试');
      db.prepare(`INSERT INTO account_device_bind_challenges
        (challenge_id, account_id, installation_id, client_type, name, platform,
         public_key, nonce, attempts, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 5, ?, ?)`)
        .run(challengeId, accountId, installationId, clientType, cleanName,
          cleanPlatform, publicKey, nonce, now + 5 * 60_000, now);
      return { challengeId, installationId, nonce, transcript, expiresAt: now + 5 * 60_000 };
    },
    installationForAssertion(accountId, installationId) {
      const row = requireActiveInstallation(accountId, installationId);
      if (!row.public_key_fingerprint) {
        throw accountError(403, 'installation_key_missing', '安装实例未完成公钥证明绑定');
      }
      return row;
    },
    completeInstallationChallenge(accountId, { challengeId, signature, sessionId }, now = Date.now()) {
      if (typeof challengeId !== 'string' || !/^[\w-]{43}$/.test(challengeId) ||
          typeof signature !== 'string' || !/^[0-9a-f]{128}$/.test(signature)) {
        throw accountError(401, 'installation_proof_invalid', '客户端安装证明无效');
      }
      db.exec('BEGIN IMMEDIATE');
      try {
        const challenge = db.prepare(`SELECT * FROM account_device_bind_challenges
          WHERE challenge_id = ? AND account_id = ?`).get(challengeId, accountId);
        if (!challenge || challenge.expires_at <= now || challenge.attempts <= 0) {
          db.exec('COMMIT');
          throw accountError(401, 'installation_proof_expired', '客户端安装证明已过期');
        }
        const transcript = JSON.stringify([
          'crossdesk.account-installation.v1', challenge.account_id,
          challenge.installation_id, challenge.client_type, challenge.name,
          challenge.platform, challenge.public_key, challenge.nonce,
        ]);
        let valid = false;
        try {
          const publicKey = createPublicKey({
            key: Buffer.concat([publicKeyPrefix, Buffer.from(challenge.public_key, 'hex')]),
            format: 'der',
            type: 'spki',
          });
          valid = verifySignature(null, Buffer.from(transcript), publicKey, Buffer.from(signature, 'hex'));
        } catch {
          valid = false;
        }
        if (!valid) {
          db.prepare(`UPDATE account_device_bind_challenges SET attempts = attempts - 1
            WHERE challenge_id = ?`).run(challengeId);
          db.exec('COMMIT');
          throw accountError(401, 'installation_proof_invalid', '客户端安装证明无效');
        }
        const user = account.get(accountId);
        if (!user || user.disabled) throw accountError(401, 'account_unavailable', '账号不可用');
        const fingerprint = createHash('sha256').update(Buffer.from(challenge.public_key, 'hex')).digest('hex');
        const keyOwner = db.prepare(`SELECT account_id FROM account_devices
          WHERE public_key_fingerprint = ? ORDER BY (revoked_at IS NULL) DESC LIMIT 1`).get(fingerprint);
        if (keyOwner && keyOwner.account_id !== accountId) {
          throw accountError(409, 'installation_key_already_bound', '此安装公钥已绑定到其他账号');
        }
        const existingDevice = install.get(challenge.installation_id);
        if (existingDevice && (existingDevice.account_id !== accountId ||
            existingDevice.public_key_fingerprint !== fingerprint)) {
          throw accountError(409, 'installation_key_already_bound', '此安装公钥已绑定到其他账号');
        }
        if (existingDevice) {
          const nextAuthzVersion = existingDevice.authz_version + Number(existingDevice.revoked_at !== null);
          db.prepare(`UPDATE account_devices SET client_type = ?, name = ?, platform = ?,
            authz_version = authz_version + CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END,
            revoked_at = NULL, last_seen_at = ? WHERE installation_id = ? AND account_id = ?`)
            .run(challenge.client_type, challenge.name, challenge.platform, now,
              challenge.installation_id, accountId);
          if (existingDevice.revoked_at !== null) {
            recordDeviceAuthorizationEvent(accountId, challenge.installation_id,
              nextAuthzVersion, 'restored', 'device_rebound', now);
          }
        } else {
          try {
            db.prepare(`INSERT INTO account_devices
              (installation_id, account_id, client_type, name, platform, public_key_fingerprint,
               created_at, last_seen_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
              .run(challenge.installation_id, accountId, challenge.client_type,
                challenge.name, challenge.platform, fingerprint, now, now);
          } catch (error) {
            if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
              throw accountError(409, 'installation_key_already_bound', '此安装公钥已绑定到其他账号');
            }
            throw error;
          }
        }
        const currentDevice = install.get(challenge.installation_id);
        enqueueAccountInstallation(accountId, currentDevice.installation_id,
          currentDevice.public_key_fingerprint, currentDevice.authz_version,
          currentDevice.revoked_at !== null, currentDevice.client_type, now);
        if (sessionId) {
          const session = db.prepare(`UPDATE account_sessions SET installation_id = ?
            WHERE account_id = ? AND session_id = ? AND revoked_at IS NULL`)
            .run(challenge.installation_id, accountId, sessionId);
          if (session.changes !== 1) throw accountError(401, 'session_unavailable', '登录会话已失效');
          db.prepare(`UPDATE device_credentials SET installation_id = ?, authz_version = ?
            WHERE session_id = ? AND revoked_at IS NULL`)
            .run(challenge.installation_id, install.get(challenge.installation_id).authz_version, sessionId);
        }
        db.prepare('DELETE FROM account_device_bind_challenges WHERE challenge_id = ?').run(challengeId);
        db.exec('COMMIT');
        return install.get(challenge.installation_id);
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch {}
        throw error;
      }
    },
    touchInstallation(accountId, installationId, now = Date.now()) {
      requireActiveInstallation(accountId, installationId);
      db.prepare('UPDATE account_devices SET last_seen_at = ? WHERE installation_id = ?')
        .run(now, installationId);
    },
    linkHostDevice(accountId, installationId, hostDeviceId, now = Date.now()) {
      requireActiveInstallation(accountId, installationId);
      if (typeof hostDeviceId !== 'string' || !hostIdPattern.test(hostDeviceId)) {
        throw accountError(400, 'invalid_host_device_id', '主机设备 ID 无效');
      }
      const existing = db.prepare('SELECT * FROM host_device_links WHERE host_device_id = ?').get(hostDeviceId);
      const publicKeyFingerprint = requireActiveInstallation(accountId, installationId).public_key_fingerprint;
      if (!publicKeyFingerprint) {
        throw accountError(403, 'installation_key_missing', '安装实例未完成公钥证明绑定');
      }
      if (existing && !existing.revoked && existing.account_id === accountId && existing.installation_id === installationId) {
        if (existing.public_key_fingerprint !== publicKeyFingerprint) {
          throw accountError(409, 'host_key_fingerprint_conflict', '主机公钥与安装实例不一致');
        }
        return { ...existing, changed: false };
      }
      if (existing && (existing.account_id !== accountId || existing.installation_id !== installationId)) {
        throw accountError(409, 'host_device_already_linked', '主机设备已绑定到其他账号');
      }
      if (existing && existing.public_key_fingerprint !== publicKeyFingerprint) {
        throw accountError(409, 'host_key_fingerprint_conflict', '主机公钥与安装实例不一致');
      }
      const version = (existing?.version ?? 0) + 1;
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare(`INSERT INTO host_device_links
          (host_device_id, account_id, installation_id, public_key_fingerprint, version, revoked, updated_at)
          VALUES (?, ?, ?, ?, ?, 0, ?)
          ON CONFLICT(host_device_id) DO UPDATE SET account_id = excluded.account_id,
            installation_id = excluded.installation_id, version = excluded.version,
            public_key_fingerprint = excluded.public_key_fingerprint,
            revoked = 0, updated_at = excluded.updated_at`)
          .run(hostDeviceId, accountId, installationId, publicKeyFingerprint, version, now);
        enqueueHostLink(accountId, installationId, hostDeviceId,
          publicKeyFingerprint, version, true, now);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return { host_device_id: hostDeviceId, account_id: accountId, installation_id: installationId,
        version, revoked: 0, updated_at: now, changed: true };
    },
    revokeHostDevice(accountId, installationId, hostDeviceId, now = Date.now()) {
      const current = db.prepare('SELECT * FROM host_device_links WHERE host_device_id = ?').get(hostDeviceId);
      if (!current || current.account_id !== accountId || current.installation_id !== installationId) {
        throw accountError(404, 'host_device_not_found', '主机设备关联不存在');
      }
      if (current.revoked) return { ...current, changed: false };
      const version = current.version + 1;
      const installation = install.get(installationId);
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare(`UPDATE host_device_links SET version = ?, revoked = 1, updated_at = ?
          WHERE host_device_id = ? AND version = ?`).run(version, now, hostDeviceId, current.version);
        enqueueHostLink(accountId, installationId, hostDeviceId,
          installation.public_key_fingerprint, version, false, now);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return { host_device_id: hostDeviceId, account_id: accountId, installation_id: installationId,
        version, revoked: 1, updated_at: now, changed: true };
    },
    revokeInstallation(accountId, installationId, now = Date.now()) {
      const existing = install.get(installationId);
      if (!existing || existing.account_id !== accountId) {
        throw accountError(404, 'installation_not_found', '账号安装实例不存在');
      }
      if (existing.revoked_at !== null) {
        return { installationId: existing.installation_id, revokedAt: existing.revoked_at,
          hostLinksRevoked: true, changed: false };
      }
      db.exec('BEGIN IMMEDIATE');
      try {
        const authzVersion = existing.authz_version + 1;
        db.prepare(`UPDATE account_devices SET revoked_at = ?, authz_version = authz_version + 1
          WHERE installation_id = ? AND account_id = ? AND revoked_at IS NULL`)
          .run(now, installationId, accountId);
        recordDeviceAuthorizationEvent(accountId, installationId,
          authzVersion, 'revoked', 'device_removed', now);
        db.prepare(`UPDATE account_sessions SET revoked_at = ?
          WHERE installation_id = ? AND revoked_at IS NULL`).run(now, installationId);
        db.prepare(`UPDATE device_credentials SET revoked_at = ?, authz_version = authz_version + 1
          WHERE installation_id = ? AND revoked_at IS NULL`).run(now, installationId);
        db.prepare('DELETE FROM account_device_bind_challenges WHERE installation_id = ?').run(installationId);
        enqueueAccountInstallation(accountId, installationId, existing.public_key_fingerprint,
          authzVersion, true, existing.client_type, now);
        const links = db.prepare(`SELECT host_device_id, version FROM host_device_links
          WHERE installation_id = ? AND account_id = ? AND revoked = 0`).all(installationId, accountId);
        for (const link of links) {
          const version = link.version + 1;
          db.prepare(`UPDATE host_device_links SET version = ?, revoked = 1, updated_at = ?
            WHERE host_device_id = ? AND version = ?`).run(version, now, link.host_device_id, link.version);
          enqueueHostLink(accountId, installationId, link.host_device_id,
            existing.public_key_fingerprint, version, false, now);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return { installationId: existing.installation_id, revokedAt: now,
        hostLinksRevoked: true, changed: true };
    },
    installation(accountId, installationId) {
      const row = install.get(installationId);
      return row?.account_id === accountId ? row : null;
    },
    installations(accountId) {
      return db.prepare(`SELECT installation_id AS installationId, client_type AS clientType,
        name, platform, public_key_fingerprint AS publicKeyFingerprint, created_at AS createdAt,
        last_seen_at AS lastSeenAt, authz_version AS authorizationVersion
        FROM account_devices WHERE account_id = ? AND revoked_at IS NULL ORDER BY last_seen_at DESC`)
        .all(accountId);
    },
    deviceAuthorizationEvents(accountId, afterEventId = 0, limit = 100) {
      return db.prepare(`SELECT event_id AS eventId, installation_id AS installationId,
        authz_version AS authorizationVersion, event_type AS eventType,
        reason, created_at AS createdAt FROM account_device_authorization_events
        WHERE account_id = ? AND event_id > ? ORDER BY event_id LIMIT ?`)
        .all(accountId, Math.max(0, Math.trunc(afterEventId)), Math.max(1, Math.min(500, Math.trunc(limit))));
    },
    hostLinkReferences(accountId) {
      return db.prepare(`SELECT host_device_id AS hostDeviceId, installation_id AS installationId,
        version, updated_at AS updatedAt FROM host_device_links
        WHERE account_id = ? AND revoked = 0 ORDER BY installation_id, host_device_id`).all(accountId);
    },
    pendingSyncEvents(limit = 100) {
      return db.prepare(`SELECT event_id AS eventId, event_type AS eventType,
        aggregate_id AS aggregateId, version, payload_json AS payloadJson, attempts,
        last_status AS lastStatus FROM account_sync_outbox
        WHERE delivered_at IS NULL AND NOT EXISTS (
          SELECT 1 FROM account_sync_outbox newer
          WHERE newer.event_type = account_sync_outbox.event_type
            AND newer.aggregate_id = account_sync_outbox.aggregate_id
            AND newer.version > account_sync_outbox.version
            AND newer.delivered_at IS NULL
        ) ORDER BY CASE event_type WHEN 'installation' THEN 0 WHEN 'host_link' THEN 1 ELSE 2 END,
          event_id LIMIT ?`).all(Math.max(1, Math.min(500, limit)));
    },
    markSyncEventDelivered(eventId, now = Date.now()) {
      const event = db.prepare(`SELECT event_type, aggregate_id, version FROM account_sync_outbox
        WHERE event_id = ? AND delivered_at IS NULL`).get(eventId);
      if (!event) return;
      db.prepare(`UPDATE account_sync_outbox SET delivered_at = ?, attempts = attempts + 1,
        last_status = 200 WHERE event_type = ? AND aggregate_id = ? AND version <= ?
          AND delivered_at IS NULL`).run(now, event.event_type, event.aggregate_id, event.version);
    },
    markSyncEventAttempt(eventId, status) {
      db.prepare(`UPDATE account_sync_outbox SET attempts = attempts + 1, last_status = ?
        WHERE event_id = ? AND delivered_at IS NULL`).run(status, eventId);
    },
    close() { db.close(); },
  };
}
