'use strict';

const crypto = require('node:crypto');

class AccountError extends Error {
  constructor(code) {
    super(code);
    this.name = 'AccountError';
    this.code = code;
  }
}

class AccountClient {
  constructor(url, identity, entryProvider) {
    this.url = url.replace(/\/+$/, '');
    this.identity = identity;
    this.entryProvider = entryProvider;
    this.accessToken = '';
    this.refreshToken = null;
    this.expiresAt = 0;
    this.installationId = '';
    this.user = null;
    this.refreshing = null;
  }

  async entry(account, purpose = 'refresh') {
    if (this.entryProvider) return this.entryProvider(account, purpose);
    try {
      const { AsyncEntry } = await import('@napi-rs/keyring');
      const name = crypto.createHash('sha256')
        .update(`${this.identity}\n${this.url}\n${account}\n${purpose}`).digest('hex');
      return new AsyncEntry('crossdesk-cli-account', name, { linux: { store: 'secret-service' } });
    } catch {
      throw new AccountError('CREDENTIAL_STORE_UNAVAILABLE');
    }
  }

  async request(method, path, body, bearer) {
    let response;
    try {
      response = await fetch(new URL(path.replace(/^\//, ''), `${this.url}/`), {
        method,
        cache: 'no-store',
        signal: AbortSignal.timeout(15000),
        headers: {
          accept: 'application/json',
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch {
      throw new AccountError('ACCOUNT_SERVICE_UNAVAILABLE');
    }
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new AccountError(typeof result.error === 'string' ? result.error : 'ACCOUNT_REQUEST_FAILED');
      error.status = response.status;
      throw error;
    }
    return result;
  }

  async restore() {
    try {
      this.refreshToken = await (await this.entry('session')).getPassword();
    } catch {
      throw new AccountError('CREDENTIAL_STORE_UNAVAILABLE');
    }
    if (!this.refreshToken) return;
    await this.refresh();
    if (!this.installationId) await this.bindInstallation();
  }

  async refresh() {
    if (this.refreshing) return this.refreshing;
    const task = this.rotateRefreshToken();
    this.refreshing = task;
    try {
      await task;
    } finally {
      if (this.refreshing === task) this.refreshing = null;
    }
  }

  async rotateRefreshToken() {
    if (!this.refreshToken) throw new AccountError('ACCOUNT_LOGIN_REQUIRED');
    try {
      const result = await this.request('POST', '/api/auth/refresh', { refreshToken: this.refreshToken });
      if (!result.accessToken || !result.refreshToken) throw new AccountError('ACCOUNT_REFRESH_INVALID');
      await (await this.entry('session')).setPassword(result.refreshToken);
      this.refreshToken = result.refreshToken;
      this.accessToken = result.accessToken;
      this.expiresAt = Number(result.expiresAt) || 0;
      this.installationId = result.installationId || this.installationId;
      this.user = result.user || null;
      if (!this.installationId && this.user) await this.bindInstallation();
    } catch (error) {
      if (error.status === 401 || ['refresh_invalid', 'refresh_revoked', 'refresh_replayed',
        'account_unavailable', 'installation_revoked'].includes(error.code)) {
        await this.clearSession(error.code === 'installation_revoked' || error.code === 'account_unavailable');
      }
      throw error;
    }
  }

  async requireSignedIn() {
    if (!this.refreshToken) throw new AccountError('ACCOUNT_LOGIN_REQUIRED');
    if (!this.accessToken || this.expiresAt <= Date.now() + 30000) await this.refresh();
    if (!this.installationId) throw new AccountError('ACCOUNT_INSTALLATION_REQUIRED');
  }

  async authenticated(method, path, body) {
    await this.requireSignedIn();
    try {
      return await this.request(method, path, body, this.accessToken);
    } catch (error) {
      if (error.status !== 401 || error.code !== 'authentication_required') throw error;
      await this.refresh();
      return this.request(method, path, body, this.accessToken);
    }
  }

  async clearSession(removeInstallationKey = false) {
    if (removeInstallationKey && this.user?.id) {
      try {
        const key = await this.entry(this.user.id, 'installation-ed25519-v1');
        await key.deletePassword().catch(() => {});
      } catch {
        throw new AccountError('CREDENTIAL_STORE_UNAVAILABLE');
      }
    }
    try {
      const entry = await this.entry('session');
      await entry.deletePassword().catch(() => {});
    } catch {
      throw new AccountError('CREDENTIAL_STORE_UNAVAILABLE');
    }
    this.refreshToken = null;
    this.accessToken = '';
    this.expiresAt = 0;
    this.installationId = '';
    this.user = null;
  }

  async accept(result) {
    if (!result.accessToken || !result.refreshToken || !result.user?.id)
      throw new AccountError('ACCOUNT_SESSION_INVALID');
    this.accessToken = result.accessToken;
    this.refreshToken = result.refreshToken;
    this.expiresAt = Number(result.expiresAt) || 0;
    this.installationId = result.installationId || '';
    this.user = result.user;
    try {
      await (await this.entry('session')).setPassword(this.refreshToken);
    } catch {
      await this.clearSession();
      throw new AccountError('CREDENTIAL_STORE_UNAVAILABLE');
    }
    if (!this.installationId) await this.bindInstallation();
  }

  async installationKey() {
    if (!this.user?.id) throw new AccountError('ACCOUNT_LOGIN_REQUIRED');
    const entry = await this.entry(this.user.id, 'installation-ed25519-v1');
    const saved = await entry.getPassword();
    if (saved) {
      const pair = JSON.parse(saved);
      if (typeof pair.privateKey === 'string' && /^[0-9a-f]{64}$/.test(pair.publicKey)) return pair;
      throw new AccountError('ACCOUNT_INSTALLATION_KEY_INVALID');
    }
    const pair = crypto.generateKeyPairSync('ed25519');
    const privateKey = pair.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const publicDer = pair.publicKey.export({ format: 'der', type: 'spki' });
    const value = { privateKey, publicKey: publicDer.subarray(publicDer.length - 32).toString('hex') };
    await entry.setPassword(JSON.stringify(value));
    return value;
  }

  async bindInstallation() {
    const key = await this.installationKey();
    const challenge = await this.request('POST', '/api/devices/challenge', {
      clientType: 'cli',
      name: 'CrossDesk CLI',
      platform: process.platform,
      publicKey: key.publicKey,
    }, this.accessToken);
    const signature = crypto.sign(null, Buffer.from(challenge.transcript, 'utf8'), key.privateKey).toString('hex');
    const complete = await this.request('POST', '/api/devices/complete', {
      challengeId: challenge.challengeId,
      signature,
    }, this.accessToken);
    this.installationId = complete.installation?.installationId || challenge.installationId || '';
    if (!this.installationId) throw new AccountError('ACCOUNT_INSTALLATION_INVALID');
  }

  async registrationStart(email) {
    return this.request('POST', '/api/auth/register/start', { email });
  }
  async registrationFinish(email, password, challengeId, code) {
    await this.accept(await this.request('POST', '/api/auth/register/verify', {
      email, password, challengeId, code,
    }));
  }
  async passwordLogin(email, password) {
    await this.accept(await this.request('POST', '/api/auth/password-login', { email, password }));
  }
  async passwordResetStart(email) {
    return this.request('POST', '/api/auth/password-reset/start', { email });
  }
  async passwordResetFinish(challengeId, code, password) {
    const result = await this.request('POST', '/api/auth/password-reset/complete', { challengeId, code, password });
    await this.clearSession(true);
    return result;
  }

  async devices() {
    const result = await this.authenticated('GET', '/api/devices');
    return Array.isArray(result.installations) ? result.installations : [];
  }
  async ownsHostDevice(hostDeviceId) {
    if (!hostDeviceId || !this.refreshToken) return false;
    const installations = await this.devices();
    return installations.some((installation) =>
      Array.isArray(installation.hosts) &&
      installation.hosts.some((host) => host.id === hostDeviceId));
  }
  async removeDevice(installationId) {
    const result = await this.authenticated('DELETE', `/api/devices/${encodeURIComponent(installationId)}`);
    if (installationId === this.installationId) await this.clearSession(true);
    return result;
  }
  async revokeCurrentInstallation() {
    if (!this.installationId) return this.clearSession(true);
    await this.authenticated('DELETE', `/api/devices/${encodeURIComponent(this.installationId)}`);
    await this.clearSession(true);
  }
  async signalLoginCredentials() {
    await this.requireSignedIn();
    const key = await this.installationKey();
    const assertion = await this.authenticated('POST', '/api/auth/signal-assertion', {});
    if (typeof assertion.assertion !== 'string' || !assertion.assertion)
      throw new AccountError('ACCOUNT_ASSERTION_INVALID');
    return {
      assertion: assertion.assertion,
      installation_id: this.installationId,
      public_key: key.publicKey,
      private_key: key.privateKey,
    };
  }
  async adminAccounts(page = 1) {
    return this.authenticated('GET', `/api/admin/accounts?page=${page}&pageSize=50`);
  }
  async registrationEmails() {
    const result = await this.authenticated('GET', '/api/admin/registration-emails');
    return Array.isArray(result.emails) ? result.emails : [];
  }
  async setRegistrationEmail(email, allowed) {
    return this.authenticated(allowed ? 'POST' : 'DELETE', '/api/admin/registration-emails', { email });
  }
  async setTurnAccess(accountId, enabled) {
    return this.authenticated('PUT', `/api/admin/accounts/${encodeURIComponent(accountId)}/turn-access`, { enabled });
  }
  async disableAccount(accountId) {
    return this.authenticated('POST', `/api/admin/accounts/${encodeURIComponent(accountId)}/disable`, {});
  }
  async logout() {
    try {
      if (this.accessToken) await this.authenticated('POST', '/api/auth/logout', {});
    } finally {
      await this.clearSession();
    }
  }
}

async function authenticateInteractively(client, ask, secret) {
  while (true) {
    const flow = (await ask('账号操作 [login/register/reset]：')).toLowerCase() || 'login';
    if (!['login', 'register', 'reset'].includes(flow)) throw new AccountError('INVALID_ARGUMENT');
    const email = await ask('账号邮箱：');
    if (flow === 'login') {
      const password = await secret('账号密码（隐藏输入）：');
      try {
        await client.passwordLogin(email, password.toString());
      } finally {
        password.fill(0);
      }
      return 'signed-in';
    }
    const start = flow === 'register'
      ? await client.registrationStart(email)
      : await client.passwordResetStart(email);
    if (!start.challengeId) {
      if (flow === 'reset') {
        process.stdout.write('如果邮箱对应可用账号，验证码将发送到该邮箱。\n');
        return 'reset-pending';
      }
      throw new AccountError('CHALLENGE_INVALID');
    }
    const code = await secret('邮箱验证码（隐藏输入）：');
    try {
      if (flow === 'register') {
        const password = await secret('设置账号密码（隐藏输入）：');
        try {
          await client.registrationFinish(email, password.toString(), start.challengeId, code.toString());
        } finally {
          password.fill(0);
        }
      } else {
        const password = await secret('新账号密码（隐藏输入）：');
        try {
          await client.passwordResetFinish(start.challengeId, code.toString(), password.toString());
        } finally {
          password.fill(0);
        }
        process.stdout.write('密码已重置，请使用新密码再次登录。\n');
        continue;
      }
    } finally {
      code.fill(0);
    }
    return 'signed-in';
  }
}

module.exports = { AccountClient, AccountError, authenticateInteractively };
