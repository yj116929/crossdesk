import { http } from '@kit.NetworkKit';
import { MobileStore } from './MobileStore';
import bridge from 'libcrossdesk.so';

export interface AccountUser { id: string; email: string; admin: boolean; }
export interface AccountHost { id: string; online: boolean; platform: string; lastOnlineAt?: number; clientVersion?: string; }
export interface AccountDevice { installationId: string; name: string; platform: string; current: boolean; hosts: AccountHost[]; }
export interface AdminAccount { accountId: string; email: string; disabled: boolean; turnAccess: boolean; installationCount: number; }

export class AccountSession {
  serviceUrl: string = '';
  user: AccountUser | undefined = undefined;
  installationId: string = '';
  devices: AccountDevice[] = [];
  accounts: AdminAccount[] = [];
  registrationEmails: string[] = [];
  adminPage: number = 1;
  adminPages: number = 1;
  relayAvailable: boolean = false;
  accessToken: string = '';
  private refreshToken: string = '';
  private expiresAt: number = 0;
  private challengeId: string = '';
  private challengePurpose: string = '';
  private pendingEmail: string = '';
  private eventId: number = 0;
  private requestGeneration: number = 0;
  private refreshing?: Promise<void>;
  constructor(private store: MobileStore, private changed: () => void, private revoked: () => void) {}

  get signedIn(): boolean { return this.user !== undefined && this.installationId !== '' && this.refreshToken !== ''; }
  ownsHostDevice(hostId: string): boolean {
    return this.signedIn && !!hostId && this.devices.some((device: AccountDevice) =>
      device.hosts.some((host: AccountHost) => host.id === hostId));
  }
  configure(url: string): void {
    const normalized = url.trim().replace(/\/+$/, '');
    if (normalized === this.serviceUrl) return;
    this.clear(); this.serviceUrl = normalized;
  }
  async restore(): Promise<void> {
    if (!this.serviceUrl) return;
    const saved = await this.store.secret(`account-refresh:${this.serviceUrl}`);
    if (!saved) return;
    this.refreshToken = saved;
    try { await this.refresh(); await this.reload(); }
    catch (error) {
      if (this.isRevocation((error as AccountFailure).code)) { await this.clearCredentials(true); this.changed(); }
      else throw error;
    }
  }
  async registerStart(email: string): Promise<void> {
    this.pendingEmail = email.trim(); this.challengePurpose = 'register';
    const result = await this.request('POST', '/api/auth/register/start', { email: this.pendingEmail });
    this.challengeId = this.string(result, 'challengeId');
  }
  async registerComplete(code: string, password: string): Promise<void> {
    this.requireChallenge('register');
    const result = await this.request('POST', '/api/auth/register/verify', { challengeId: this.challengeId, code: code.trim(), password });
    await this.accept(result); this.challengeId = ''; this.challengePurpose = '';
  }
  async login(email: string, password: string): Promise<void> {
    this.pendingEmail = email.trim();
    const result = await this.request('POST', '/api/auth/password-login', { email: this.pendingEmail, password });
    await this.accept(result);
    this.challengeId = ''; this.challengePurpose = '';
  }
  async resetStart(email: string): Promise<boolean> {
    this.pendingEmail = email.trim(); this.challengePurpose = 'password-reset';
    const result = await this.request('POST', '/api/auth/password-reset/start', { email: this.pendingEmail });
    this.challengeId = this.string(result, 'challengeId'); return this.challengeId !== '';
  }
  async resetComplete(code: string, password: string): Promise<void> {
    this.requireChallenge('password-reset');
    await this.request('POST', '/api/auth/password-reset/complete', { challengeId: this.challengeId, code: code.trim(), password });
    this.challengeId = ''; this.challengePurpose = ''; await this.clearCredentials(true); this.revoked();
  }
  async reload(): Promise<void> {
    if (!this.refreshToken) return;
    const me = await this.auth('GET', '/api/me');
    const rawUser = me['user'] as Record<string, Object> | undefined;
    if (rawUser) this.user = { id: String(rawUser['id'] ?? ''), email: String(rawUser['email'] ?? ''), admin: rawUser['admin'] === true };
    this.installationId = String(me['installationId'] ?? this.installationId);
    this.relayAvailable = me['relayAvailable'] === true;
    const directory = await this.auth('GET', '/api/devices');
    this.devices = (directory['installations'] as AccountDevice[] | undefined) ?? [];
    this.changed();
  }
  async pollRevocations(): Promise<void> {
    if (!this.signedIn) return;
    const result = await this.auth('GET', `/api/devices/events?afterEventId=${this.eventId}&limit=100`);
    const events = result['events'] as Array<Record<string, Object>> | undefined;
    let changed = false;
    for (const event of events ?? []) {
      this.eventId = Math.max(this.eventId, Number(event['eventId'] ?? 0));
      if (String(event['installationId'] ?? '') === this.installationId && String(event['eventType'] ?? '') === 'revoked') {
        await this.clearCredentials(true); this.revoked(); return;
      }
      changed = true;
    }
    if (changed) await this.reload();
  }
  async removeInstallation(id: string): Promise<void> {
    await this.auth('DELETE', `/api/devices/${encodeURIComponent(id)}`);
    if (id === this.installationId) { await this.clearCredentials(true); this.revoked(); }
    else await this.reload();
  }
  async logout(): Promise<void> {
    try { if (this.accessToken) await this.auth('POST', '/api/auth/logout', {}); } catch (_) {}
    await this.clearCredentials(); this.changed();
  }
  async accountSignalAssertion(): Promise<string> {
    if (!this.signedIn) throw new Error('请先登录账号');
    const result = await this.auth('POST', '/api/auth/signal-assertion', {});
    return String(result['assertion'] ?? '');
  }
  async adminPageLoad(page: number): Promise<void> {
    if (!this.user?.admin) throw new Error('需要管理员权限');
    const [accounts, emails] = await Promise.all([
      this.auth('GET', `/api/admin/accounts?page=${Math.max(1, page)}&pageSize=20`),
      this.auth('GET', '/api/admin/registration-emails')
    ]);
    this.accounts = (accounts['accounts'] as AdminAccount[] | undefined) ?? [];
    this.registrationEmails = ((emails['emails'] as Array<string | Record<string, Object>> | undefined) ?? []).map((item: string | Record<string, Object>) => typeof item === 'string' ? item : String(item['email'] ?? ''));
    this.adminPage = Number(accounts['page'] ?? page); this.adminPages = Math.max(1, Number(accounts['pages'] ?? 1)); this.changed();
  }
  async allowEmail(email: string, enabled: boolean): Promise<void> {
    await this.auth(enabled ? 'POST' : 'DELETE', '/api/admin/registration-emails', { email }); await this.adminPageLoad(this.adminPage);
  }
  async setTurnAccess(accountId: string, enabled: boolean): Promise<void> {
    await this.auth('PUT', `/api/admin/accounts/${encodeURIComponent(accountId)}/turn-access`, { enabled }); await this.adminPageLoad(this.adminPage);
  }
  async disableAccount(accountId: string): Promise<void> {
    await this.auth('POST', `/api/admin/accounts/${encodeURIComponent(accountId)}/disable`, {}); await this.adminPageLoad(this.adminPage);
  }
  async signTranscript(transcript: string): Promise<string> {
    return bridge.mobileSignTrustTranscript(await this.signingKey(), transcript);
  }
  private async accept(result: Record<string, Object>): Promise<void> {
    const user = result['user'] as Record<string, Object> | undefined;
    const refresh = this.string(result, 'refreshToken'), access = this.string(result, 'accessToken');
    const accountId = String(user?.['id'] ?? '');
    if (!refresh || !access || !accountId) throw new Error('账号登录响应无效');
    if (this.user && this.user.id !== accountId) {
      this.requestGeneration++;
      this.refreshing = undefined;
      this.clearDirectory();
    }
    this.user = { id: accountId, email: String(user?.['email'] ?? ''), admin: user?.['admin'] === true };
    this.refreshToken = refresh; this.accessToken = access; this.expiresAt = Number(result['expiresAt'] ?? 0);
    this.installationId = String(result['installationId'] ?? '');
    await this.store.saveSecret(`account-refresh:${this.serviceUrl}`, refresh);
    if (!this.installationId) await this.bindInstallation();
    await this.reload(); this.changed();
  }
  private async bindInstallation(): Promise<void> {
    const info = JSON.parse(bridge.mobileTrustInfo(await this.signingKey(), '')) as { pairing: string };
    const pairing = JSON.parse(info.pairing) as { public_key: string };
    const challenge = await this.auth('POST', '/api/devices/challenge', {
      clientType: 'harmony', name: 'PerchDesk HarmonyOS', platform: 'harmony', publicKey: pairing.public_key
    });
    const signature = await this.signTranscript(String(challenge['transcript'] ?? ''));
    const completed = await this.auth('POST', '/api/devices/complete', { challengeId: challenge['challengeId'], signature });
    const install = completed['installation'] as Record<string, Object> | undefined;
    this.installationId = String(install?.['installationId'] ?? challenge['installationId'] ?? '');
    if (!this.installationId) throw new Error('账号设备绑定失败');
  }
  async signingKey(): Promise<string> {
    const accountId = this.user?.id;
    if (!accountId) throw new Error('请先登录账号');
    const key = `account-device-trust:${accountId}`;
    let seed = await this.store.secret(key);
    const marker = `accountTrustInitialized:${accountId}`;
    if (!seed) {
      if (this.store.flag(marker)) throw new Error('账号设备签名密钥缺失，请重新登录或删除此设备后重新绑定');
      seed = bridge.mobileGenerateTrustKey();
      await this.store.saveSecret(key, seed);
      this.store.put(marker, true);
    }
    bridge.mobileTrustInfo(seed, '');
    return seed;
  }
  private async auth(method: string, path: string, body?: Record<string, Object>): Promise<Record<string, Object>> {
    const generation = this.requestGeneration;
    await this.ensureAccess();
    if (generation !== this.requestGeneration) throw new Error('account_session_changed');
    try {
      const result = await this.request(method, path, body, this.accessToken);
      if (generation !== this.requestGeneration) throw new Error('account_session_changed');
      return result;
    }
    catch (error) {
      const failure = error as AccountFailure;
      if (generation !== this.requestGeneration) throw new Error('account_session_changed');
      if (failure.status === 401 && failure.code === 'authentication_required') {
        await this.refresh();
        if (generation !== this.requestGeneration) throw new Error('account_session_changed');
        const result = await this.request(method, path, body, this.accessToken);
        if (generation !== this.requestGeneration) throw new Error('account_session_changed');
        return result;
      }
      if (failure.status === 401 || this.isRevocation(failure.code)) { await this.clearCredentials(true); this.revoked(); }
      throw error;
    }
  }
  private async ensureAccess(): Promise<void> {
    if (!this.refreshToken) throw new Error('请先登录账号');
    if (!this.accessToken || this.expiresAt <= Date.now() + 30000) await this.refresh();
  }
  private async refresh(): Promise<void> {
    if (this.refreshing) return this.refreshing;
    const generation = this.requestGeneration;
    const serviceUrl = this.serviceUrl;
    const previous = this.refreshToken;
    const task = this.rotateRefreshToken(generation, serviceUrl, previous);
    this.refreshing = task;
    try { await task; }
    finally { if (this.refreshing === task) this.refreshing = undefined; }
  }
  private async rotateRefreshToken(generation: number, serviceUrl: string, previous: string): Promise<void> {
    try {
      const result = await this.request('POST', '/api/auth/refresh', { refreshToken: previous }, '', serviceUrl);
      if (generation !== this.requestGeneration || serviceUrl !== this.serviceUrl) throw new Error('account_session_changed');
      const next = this.string(result, 'refreshToken'), access = this.string(result, 'accessToken');
      if (!next || !access) throw new Error('账号续期响应无效');
      await this.store.saveSecret(`account-refresh:${this.serviceUrl}`, next);
      this.refreshToken = next; this.accessToken = access; this.expiresAt = Number(result['expiresAt'] ?? 0);
      this.installationId = this.string(result, 'installationId') || this.installationId;
      const user = result['user'] as Record<string, Object> | undefined;
      if (user) {
        const id = String(user['id'] ?? ''); if (this.user && id !== this.user.id) this.clearDirectory();
        this.user = { id, email: String(user['email'] ?? ''), admin: user['admin'] === true };
      }
      if (!this.installationId && this.user) await this.bindInstallation();
    } catch (error) {
      if (generation !== this.requestGeneration || serviceUrl !== this.serviceUrl) throw new Error('account_session_changed');
      const failure = error as AccountFailure;
      if (failure.status === 401 || this.isRevocation(failure.code)) { await this.clearCredentials(true); this.revoked(); }
      throw error;
    }
  }
  private async request(method: string, path: string, body?: Record<string, Object>, token: string = '', serviceUrl: string = this.serviceUrl): Promise<Record<string, Object>> {
    if (!serviceUrl.startsWith('https://')) throw new Error('请配置 HTTPS 账号服务地址');
    const client = http.createHttp();
    try {
      const response = await client.request(`${serviceUrl}${path}`, {
        method: this.method(method), header: {
          Accept: 'application/json', 'Cache-Control': 'no-store',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(body ? { 'Content-Type': 'application/json' } : {})
        }, extraData: body ? JSON.stringify(body) : undefined, expectDataType: http.HttpDataType.STRING,
        connectTimeout: 8000, readTimeout: 12000
      });
      const result = JSON.parse(String(response.result ?? '{}')) as Record<string, Object>;
      if (response.responseCode < 200 || response.responseCode >= 300) {
        const error = new Error(String(result['message'] ?? '账号服务请求失败')) as AccountFailure;
        error.status = response.responseCode; error.code = String(result['error'] ?? 'account_request_failed'); throw error;
      }
      return result;
    } finally { client.destroy(); }
  }
  private method(method: string): http.RequestMethod {
    switch (method) { case 'GET': return http.RequestMethod.GET; case 'DELETE': return http.RequestMethod.DELETE; case 'PUT': return http.RequestMethod.PUT; default: return http.RequestMethod.POST; }
  }
  private async clearCredentials(removeDeviceProof: boolean = false): Promise<void> {
    this.requestGeneration++;
    this.refreshing = undefined;
    const accountId = this.user?.id;
    await this.store.removeSecret(`account-refresh:${this.serviceUrl}`);
    if(removeDeviceProof&&accountId){await this.store.removeSecret(`account-device-trust:${accountId}`);this.store.put(`accountTrustInitialized:${accountId}`,false);}
    this.accessToken = ''; this.refreshToken = ''; this.expiresAt = 0; this.installationId = ''; this.user = undefined; this.relayAvailable = false; this.clearDirectory();
  }
  private clear(): void { this.requestGeneration++; this.refreshing = undefined; this.accessToken = ''; this.refreshToken = ''; this.expiresAt = 0; this.installationId = ''; this.user = undefined; this.clearDirectory(); }
  private clearDirectory(): void { this.devices = []; this.accounts = []; this.registrationEmails = []; this.adminPage = 1; this.adminPages = 1; this.eventId = 0; }
  private requireChallenge(purpose: string): void { if (!this.challengeId || this.challengePurpose !== purpose) throw new Error('请先申请邮箱验证码'); }
  private string(result: Record<string, Object>, key: string): string { return typeof result[key] === 'string' ? result[key] as string : ''; }
  private isRevocation(code: string | undefined): boolean { return ['refresh_invalid','refresh_revoked','refresh_replayed','account_unavailable','installation_revoked','installation_not_found'].includes(code ?? ''); }
}

interface AccountFailure extends Error { status?: number; code?: string; }
