import type { DeviceStore } from "./store.js";
import { Failure, type Data } from "./common.js";
import { sign } from "node:crypto";

export class AccountClient {
  private accessToken = "";
  private expiresAt = 0;
  private installationId = "";
  private account: Data | null = null;
  private refreshToken: string | null = null;
  private refreshing?: Promise<void>;
  private lastEventId = 0;
  constructor(readonly store: DeviceStore, readonly serviceUrl: string) {}

  async restore() {
    this.refreshToken = await this.store.accountRefreshToken(this.serviceUrl);
    if (this.refreshToken) {
      await this.refresh();
      if (!this.installationId) await this.bindInstallation();
    }
  }
  get signedIn() { return !!this.account && !!this.installationId; }
  get hasStoredSession() { return !!this.refreshToken; }
  get user() { return this.account ? { ...this.account } : null; }

  async startRegistration(email: string) {
    return this.request("POST", "/api/auth/register/start", { email });
  }
  async finishRegistration(email: string, password: string, challengeId: string, code: string) {
    const result = await this.request("POST", "/api/auth/register/verify", { email, password, challengeId, code });
    await this.accept(result);
  }
  async passwordLogin(email: string, password: string) {
    await this.accept(await this.request("POST", "/api/auth/password-login", { email, password }));
  }
  async startPasswordReset(email: string) {
    return this.request("POST", "/api/auth/password-reset/start", { email });
  }
  async finishPasswordReset(challengeId: string, code: string, password: string) {
    const result = await this.request("POST", "/api/auth/password-reset/complete", { challengeId, code, password });
    await this.store.saveAccountRefreshToken(this.serviceUrl, null);
    this.refreshToken = null; this.accessToken = ""; this.expiresAt = 0; this.installationId = ""; this.account = null;
    return result;
  }

  async devices(): Promise<Data[]> {
    await this.requireSignedIn();
    const result = await this.authenticated("GET", "/api/devices");
    return Array.isArray(result.installations) ? result.installations : [];
  }
  async accountDirectory(): Promise<Data[]> { return this.devices(); }
  async ownsHostDevice(hostDeviceId: string): Promise<boolean> {
    if (!hostDeviceId || !this.signedIn) return false;
    const installations = await this.devices();
    return installations.some((installation) =>
      Array.isArray(installation.hosts) &&
      (installation.hosts as Data[]).some((host) => host.id === hostDeviceId));
  }
  async pollRevocations(): Promise<boolean> {
    await this.requireSignedIn();
    const result = await this.authenticated("GET", `/api/devices/events?afterEventId=${this.lastEventId}&limit=100`);
    for (const event of Array.isArray(result.events) ? result.events as Data[] : []) {
      this.lastEventId = Math.max(this.lastEventId, Number(event.eventId) || 0);
      if (event.installationId === this.installationId && event.eventType === "revoked") {
        const accountId = this.account?.id;
        if (accountId) await this.store.removeAccountInstallationKey(this.serviceUrl, accountId);
        await this.store.saveAccountRefreshToken(this.serviceUrl, null);
        this.refreshToken = null; this.accessToken = ""; this.expiresAt = 0; this.installationId = ""; this.account = null;
        return true;
      }
    }
    return false;
  }
  async removeInstallation(id: string) {
    await this.requireSignedIn();
    await this.authenticated("DELETE", `/api/devices/${encodeURIComponent(id)}`);
    if (id === this.installationId) {
      const accountId = this.account?.id;
      if (accountId) await this.store.removeAccountInstallationKey(this.serviceUrl, accountId);
      await this.store.saveAccountRefreshToken(this.serviceUrl, null);
      this.refreshToken = null; this.accessToken = ""; this.expiresAt = 0;
      this.installationId = ""; this.account = null; this.lastEventId = 0;
    }
  }
  async revokeCurrentInstallation() {
    if (!this.installationId) throw new Failure("ACCOUNT_INSTALLATION_REQUIRED");
    await this.removeInstallation(this.installationId);
  }
  async logout() {
    try { if (this.accessToken) await this.authenticated("POST", "/api/auth/logout", {}); }
    finally {
      await this.store.saveAccountRefreshToken(this.serviceUrl, null);
      this.refreshToken = null; this.accessToken = ""; this.expiresAt = 0;
      this.installationId = ""; this.account = null;
    }
  }

  async adminAccounts(page = 1, pageSize = 50) {
    await this.requireAdmin();
    return this.authenticated("GET", `/api/admin/accounts?page=${Math.max(1, page)}&pageSize=${Math.min(100, Math.max(1, pageSize))}`);
  }
  async currentAccount() {
    await this.requireSignedIn();
    return this.authenticated("GET", "/api/me");
  }
  async signalAssertion() {
    await this.requireSignedIn();
    return this.authenticated("POST", "/api/auth/signal-assertion", {});
  }
  async signalLoginCredentials(): Promise<Data> {
    await this.requireSignedIn();
    const accountId = this.account?.id;
    if (!accountId || !this.installationId) throw new Failure("ACCOUNT_INSTALLATION_REQUIRED");
    const [assertion, key] = await Promise.all([
      this.signalAssertion(),
      this.store.accountInstallationKey(this.serviceUrl, accountId),
    ]);
    if (typeof assertion.assertion !== "string" || !assertion.assertion)
      throw new Failure("ACCOUNT_ASSERTION_INVALID");
    return {
      assertion: assertion.assertion,
      installation_id: this.installationId,
      public_key: key.publicKey,
      private_key: key.privateKey,
    };
  }
  async registrationEmails(): Promise<string[]> {
    await this.requireAdmin();
    const result = await this.authenticated("GET", "/api/admin/registration-emails");
    return Array.isArray(result.emails) ? result.emails.map((value: unknown) =>
      typeof value === "string" ? value : typeof value === "object" && value && "email" in value
        ? String((value as Data).email) : "").filter(Boolean) : [];
  }
  async setRegistrationEmail(email: string, allowed: boolean) {
    await this.requireAdmin();
    return this.authenticated(allowed ? "POST" : "DELETE", "/api/admin/registration-emails", { email });
  }
  async setTurnAccess(accountId: string, enabled: boolean) {
    await this.requireAdmin();
    return this.authenticated("PUT", `/api/admin/accounts/${encodeURIComponent(accountId)}/turn-access`, { enabled });
  }
  async disableAccount(accountId: string) {
    await this.requireAdmin();
    return this.authenticated("POST", `/api/admin/accounts/${encodeURIComponent(accountId)}/disable`, {});
  }

  async requireSignedIn() {
    if (!this.refreshToken) throw new Failure("ACCOUNT_LOGIN_REQUIRED");
    if (!this.accessToken || this.expiresAt <= Date.now() + 30_000) await this.refresh();
    if (!this.installationId) throw new Failure("ACCOUNT_INSTALLATION_REQUIRED");
  }
  private async requireAdmin() {
    await this.requireSignedIn();
    if (this.account?.admin !== true) throw new Failure("ADMIN_REQUIRED");
  }
  private async accept(result: Data) {
    if (typeof result.accessToken !== "string" || typeof result.refreshToken !== "string" || !result.user?.id)
      throw new Failure("ACCOUNT_SESSION_INVALID");
    this.accessToken = result.accessToken;
    this.expiresAt = Number(result.expiresAt) || 0;
    this.refreshToken = result.refreshToken;
    this.account = result.user;
    this.installationId = result.installationId || "";
    await this.store.saveAccountRefreshToken(this.serviceUrl, this.refreshToken);
    if (!this.installationId) await this.bindInstallation();
  }
  private async bindInstallation() {
    if (!this.account?.id) throw new Failure("ACCOUNT_LOGIN_REQUIRED");
    const key = await this.store.accountInstallationKey(this.serviceUrl, this.account.id);
    const challenge = await this.request("POST", "/api/devices/challenge", {
      clientType: "mcp", name: "CrossDesk MCP", platform: process.platform, publicKey: key.publicKey,
    }, this.accessToken);
    const signature = sign(null, Buffer.from(String(challenge.transcript), "utf8"), key.privateKey).toString("hex");
    const complete = await this.request("POST", "/api/devices/complete", {
      challengeId: challenge.challengeId, signature,
    }, this.accessToken);
    this.installationId = complete.installation?.installationId || challenge.installationId || "";
    if (!this.installationId) throw new Failure("ACCOUNT_INSTALLATION_INVALID");
  }
  private async refresh() {
    if (this.refreshing) return this.refreshing;
    const task = this.rotateRefreshToken();
    this.refreshing = task;
    try { await task; }
    finally { if (this.refreshing === task) this.refreshing = undefined; }
  }
  private async rotateRefreshToken() {
    if (!this.refreshToken) throw new Failure("ACCOUNT_LOGIN_REQUIRED");
    const previous = this.refreshToken;
    try {
      const result = await this.request("POST", "/api/auth/refresh", { refreshToken: previous });
      if (typeof result.accessToken !== "string" || typeof result.refreshToken !== "string") throw new Failure("ACCOUNT_REFRESH_INVALID");
      await this.store.saveAccountRefreshToken(this.serviceUrl, result.refreshToken);
      this.refreshToken = result.refreshToken; this.accessToken = result.accessToken;
      this.expiresAt = Number(result.expiresAt) || 0; this.account = result.user || null;
      this.installationId = result.installationId || this.installationId;
      if (!this.installationId && this.account) await this.bindInstallation();
    } catch (error) {
      const failure = error as { status?: number; code?: string };
      if (failure.status === 401 || ["refresh_invalid", "refresh_revoked", "refresh_replayed", "account_unavailable", "installation_revoked"].includes(failure.code ?? "")) {
        if (this.account?.id) await this.store.removeAccountInstallationKey(this.serviceUrl, this.account.id);
        await this.store.saveAccountRefreshToken(this.serviceUrl, null);
        this.refreshToken = null; this.accessToken = ""; this.expiresAt = 0; this.installationId = ""; this.account = null;
      }
      throw error;
    }
  }
  private async authenticated(method: string, path: string, body?: Data): Promise<Data> {
    await this.requireSignedIn();
    try { return await this.request(method, path, body, this.accessToken); }
    catch (error) {
      const failure = error as { status?: number; code?: string };
      if (failure.status !== 401 || failure.code !== "authentication_required") throw error;
      await this.refresh();
      return this.request(method, path, body, this.accessToken);
    }
  }
  private async request(method: string, path: string, body?: Data, bearer?: string): Promise<Data> {
    let response: Response;
    try {
      response = await fetch(new URL(path.replace(/^\//, ""), `${this.serviceUrl.replace(/\/+$/, "")}/`), {
        method, cache: "no-store", headers: {
          Accept: "application/json",
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
          ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch { throw new Failure("ACCOUNT_SERVICE_UNAVAILABLE", false, true); }
    const result = await response.json().catch(() => ({})) as Data;
    if (!response.ok) {
      const error = new Failure(typeof result.error === "string" ? result.error : "ACCOUNT_REQUEST_FAILED", false, response.status >= 500,
        typeof result.message === "string" ? result.message : undefined);
      Object.assign(error, { status: response.status, code: typeof result.error === "string" ? result.error : "ACCOUNT_REQUEST_FAILED" });
      throw error;
    }
    return result;
  }
}
