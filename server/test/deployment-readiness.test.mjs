import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign as signEd25519 } from 'node:crypto';
import { chmodSync, copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { readSmtpConfig, smtpTransport } from '../server/email.mjs';
import { createCrossDeskAccountService } from '../server.mjs';
import { readSecretValue } from '../server/secrets.mjs';

const administratorEmail = 'stage-five-owner@example.test';
const refreshPepper = randomBytes(32).toString('base64url');

test('163 SMTP config validation checks TLS port and sender without displaying or sending credentials', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'crossdesk-smtp-config-'));
  const path = join(directory, 'smtp.json');
  const authorizationCode = randomBytes(24).toString('base64url');
  try {
    writeFileSync(path, JSON.stringify({
      host: 'smtp.163.com',
      port: 465,
      user: 'operator@163.com',
      password: authorizationCode,
    }), { mode: 0o600 });
    const loaded = readSmtpConfig(path);
    assert.equal(loaded.host, 'smtp.163.com');
    assert.equal(loaded.port, 465);
    assert.equal(loaded.user, 'operator@163.com');
    assert.equal(loaded.password.length, authorizationCode.length);

    let transportOptions;
    let messageSent = false;
    const transport = smtpTransport(path, options => {
      transportOptions = options;
      return {
        verify: async () => true,
        async sendMail() {
          messageSent = true;
          return { accepted: ['operator@163.com'] };
        },
      };
    });
    await transport.verify();
    assert.equal(transportOptions.secure, true);
    assert.equal(transportOptions.port, 465);
    assert.equal(messageSent, false);

    const invalidPort = join(directory, 'invalid-port.json');
    writeFileSync(invalidPort, JSON.stringify({
      host: 'smtp.163.com', port: 587, user: 'operator@163.com', password: authorizationCode,
    }), { mode: 0o600 });
    assert.throws(() => readSmtpConfig(invalidPort), /TLS port 465/);

    const mismatchedSender = join(directory, 'mismatched-sender.json');
    writeFileSync(mismatchedSender, JSON.stringify({
      host: 'smtp.163.com', port: 465, user: 'operator@163.com', from: 'other@163.com',
      password: authorizationCode,
    }), { mode: 0o600 });
    assert.throws(() => readSmtpConfig(mismatchedSender), /matching 163 mailbox as sender/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('service secrets load from mounted files without including their values in errors', () => {
  const directory = mkdtempSync(join(tmpdir(), 'crossdesk-secret-files-'));
  const path = join(directory, 'refresh-pepper');
  const value = randomBytes(32).toString('base64url');
  try {
    writeFileSync(path, `${value}\n`, { mode: 0o600 });
    assert.equal(readSecretValue({ CROSSDESK_REFRESH_PEPPER_FILE: path }, 'CROSSDESK_REFRESH_PEPPER'), value);
    assert.throws(() => readSecretValue({
      CROSSDESK_REFRESH_PEPPER: value,
      CROSSDESK_REFRESH_PEPPER_FILE: path,
    }, 'CROSSDESK_REFRESH_PEPPER'), error => !error.message.includes(value));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('empty database admin, device credentials, service restart, backup restore, and long offline refresh persist', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'crossdesk-account-lifecycle-'));
  const database = join(directory, 'accounts.sqlite');
  const backup = join(directory, 'backup.sqlite');
  const restored = join(directory, 'restored.sqlite');
  const internalTokenPath = join(directory, 'internal-token');
  const refreshPepperPath = join(directory, 'refresh-pepper');
  const challengePepperPath = join(directory, 'challenge-pepper');
  const initialTime = 1_800_000_000_000;
  const internalToken = randomBytes(32).toString('base64url');
  writeFileSync(internalTokenPath, internalToken, { mode: 0o600 });
  writeFileSync(refreshPepperPath, `${refreshPepper}\n`, { mode: 0o600 });
  writeFileSync(challengePepperPath, randomBytes(32).toString('base64url'), { mode: 0o600 });
  const services = [];
  async function stopService(service) {
    await service.close();
    const index = services.indexOf(service);
    if (index >= 0) services.splice(index, 1);
  }
  async function startService(file) {
    const service = createCrossDeskAccountService({
      CROSSDESK_ADMIN_EMAIL: administratorEmail,
      CROSSDESK_ACCOUNT_DB: file,
      CROSSDESK_INTERNAL_TOKEN_FILE: internalTokenPath,
      CROSSDESK_REFRESH_PEPPER_FILE: refreshPepperPath,
      CROSSDESK_CHALLENGE_PEPPER_FILE: challengePepperPath,
      CROSSDESK_SIGNAL_INTERNAL_URL: 'https://signal.example.test',
    }, {
      signalAuthority: {
        async verifyCapabilities() { return { service: 'crossdesk-signal-server', api_version: 1 }; },
        async applyHostLink() {},
        async applyInstallation() {},
        async applyTurnAccess() {},
      },
    });
    services.push(service);
    const address = await service.listen(0, '127.0.0.1');
    const response = await fetch(`http://127.0.0.1:${address.port}/healthz`);
    assert.equal(response.status, 200);
    return service;
  }

  let installation;
  let persistentSession;
  try {
    const firstService = await startService(database);
    const firstStore = firstService.store;
    assert.deepEqual(firstStore.accounts(), { accounts: [], total: 0 });
    const administrator = firstStore.createAccount(administratorEmail, { now: initialTime });
    assert.equal(administrator.is_admin, 1);

    const loginSession = firstStore.createSession(administrator.account_id, null, null, initialTime);
    const keyPair = generateKeyPairSync('ed25519');
    const encodedKey = keyPair.publicKey.export({ format: 'der', type: 'spki' });
    const publicKey = encodedKey.subarray(encodedKey.length - 32).toString('hex');
    const challenge = firstStore.createInstallationChallenge(administrator.account_id, {
      clientType: 'desktop', name: 'offline recovery test', platform: 'test', publicKey,
    }, initialTime);
    const signature = signEd25519(null, Buffer.from(challenge.transcript), keyPair.privateKey).toString('hex');
    installation = firstStore.completeInstallationChallenge(administrator.account_id, {
      challengeId: challenge.challengeId,
      signature,
      sessionId: loginSession.sessionId,
    }, initialTime + 1);
    persistentSession = firstStore.createAuthenticatedSession(
      administrator.account_id, refreshPepper, installation.installation_id, initialTime + 2);
    await stopService(firstService);
    copyFileSync(database, backup);
    chmodSync(backup, 0o600);
    copyFileSync(database, restored);
    chmodSync(restored, 0o600);

    const restartedService = await startService(database);
    const longOffline = initialTime + 45 * 24 * 60 * 60 * 1000;
    const renewedAfterRestart = restartedService.store.refreshSession(
      persistentSession.refreshToken, refreshPepper, longOffline);
    assert.equal(renewedAfterRestart.installationId, installation.installation_id);
    assert.equal(renewedAfterRestart.user.email, administratorEmail);
    assert.equal(renewedAfterRestart.expiresAt, longOffline + 15 * 60_000);
    await stopService(restartedService);

    const restoredService = await startService(backup);
    const renewedAfterRestore = restoredService.store.refreshSession(
      persistentSession.refreshToken, refreshPepper, longOffline);
    assert.equal(renewedAfterRestore.installationId, installation.installation_id);
    assert.equal(renewedAfterRestore.user.email, administratorEmail);
    await stopService(restoredService);

    const restoredCopyService = await startService(restored);
    assert.equal(restoredCopyService.store.accounts().accounts[0].isAdmin, 1);
    await stopService(restoredCopyService);
  } finally {
    await Promise.allSettled(services.map(service => service.close()));
    rmSync(directory, { recursive: true, force: true });
  }
});
