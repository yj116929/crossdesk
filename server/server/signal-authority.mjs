import { readFileSync } from 'node:fs';
import { request } from 'node:https';

function createRequestError(statusCode) {
  return Object.assign(new Error(`CrossDesk Server request failed with HTTP ${statusCode}`), { statusCode });
}

export class SignalAuthorityClient {
  constructor({ baseUrl, serviceToken, caFile, timeoutMs = 4000 } = {}) {
    if (typeof baseUrl !== 'string' || !baseUrl.trim() || typeof serviceToken !== 'string' || serviceToken.length < 32) {
      throw new Error('CROSSDESK_SIGNAL_INTERNAL_URL and a 32-character CROSSDESK_INTERNAL_TOKEN are required');
    }
    this.baseUrl = new URL(baseUrl);
    if (this.baseUrl.protocol !== 'https:' || this.baseUrl.username || this.baseUrl.password ||
        this.baseUrl.search || this.baseUrl.hash) {
      throw new Error('CrossDesk Server internal URL must be a clean HTTPS origin or base path');
    }
    this.serviceToken = serviceToken;
    this.ca = caFile ? readFileSync(caFile) : undefined;
    this.timeoutMs = timeoutMs;
  }

  request(method, path, body) {
    const url = new URL(path, this.baseUrl);
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    return new Promise((resolve, reject) => {
      const req = request(url, {
        method,
        agent: false,
        ca: this.ca,
        timeout: this.timeoutMs,
        headers: {
          Authorization: `Bearer ${this.serviceToken}`,
          Accept: 'application/json',
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
        },
      }, res => {
        const chunks = [];
        let length = 0;
        res.on('data', chunk => {
          length += chunk.length;
          if (length > 64 * 1024) req.destroy(new Error('CrossDesk Server response is too large'));
          else chunks.push(chunk);
        });
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) return reject(createRequestError(res.statusCode));
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch {
            reject(new Error('CrossDesk Server returned invalid JSON'));
          }
        });
      });
      req.on('timeout', () => req.destroy(new Error('CrossDesk Server request timed out')));
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  applyHostLink(payload) {
    return this.request('PUT', '/api/internal/account-host-links', payload);
  }

  applyInstallation(payload) {
    return this.request('PUT', '/api/internal/account-installations', payload);
  }

  serviceInfo() {
    return this.request('GET', '/api/info');
  }

  async verifyCapabilities() {
    const info = await this.serviceInfo();
    const capabilities = new Set(Array.isArray(info.capabilities) ? info.capabilities : []);
    if (info.service !== 'crossdesk-signal-server' || info.api_version !== 1 ||
        info.account_host_links !== true || !capabilities.has('device-key-login-v1') ||
        !capabilities.has('account-host-links-v1') ||
        !capabilities.has('account-installations-v1') ||
        !capabilities.has('account-assertions-v1') ||
        !capabilities.has('account-turn-access-v1') ||
        !capabilities.has('same-account-passwordless-join-v1')) {
      throw new Error('Configured signaling server does not support required account capabilities');
    }
    return info;
  }

  applyTurnAccess(payload) {
    return this.request('PUT', '/api/internal/account-turn-access', payload);
  }

  accountTurnAccess(accountId) {
    return this.request('GET', `/api/internal/account-turn-access?account_id=${encodeURIComponent(accountId)}`);
  }

  async accountHostDevices(accountId) {
    const result = await this.request('GET', `/api/internal/account-host-devices?account_id=${encodeURIComponent(accountId)}`);
    if (!Array.isArray(result.devices)) throw new Error('CrossDesk Server returned an invalid device summary');
    return result.devices;
  }
}
