import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createAccountsApi, syncPendingAccountState } from './server/accounts.mjs';
import { normalizeEmail, openAccountStore } from './server/account-store.mjs';
import { SignalAuthorityClient } from './server/signal-authority.mjs';
import { readSecretValue } from './server/secrets.mjs';

const projectDirectory = dirname(fileURLToPath(import.meta.url));

export function createCrossDeskAccountService(env = process.env, dependencies = {}) {
  normalizeEmail(env.CROSSDESK_ADMIN_EMAIL);
  const internalToken = readSecretValue(env, 'CROSSDESK_INTERNAL_TOKEN');
  const refreshPepper = readSecretValue(env, 'CROSSDESK_REFRESH_PEPPER');
  if (internalToken.length < 32) {
    throw new Error('CROSSDESK_INTERNAL_TOKEN must contain at least 32 characters');
  }
  if (refreshPepper.length < 32) {
    throw new Error('CROSSDESK_REFRESH_PEPPER must contain at least 32 characters');
  }
  if (!env.CROSSDESK_SIGNAL_INTERNAL_URL) {
    throw new Error('CROSSDESK_SIGNAL_INTERNAL_URL is required');
  }
  const store = dependencies.store ?? openAccountStore(
    env.CROSSDESK_ACCOUNT_DB || resolve(projectDirectory, 'data/accounts.sqlite'), env);
  const signalAuthority = dependencies.signalAuthority ?? (
    env.CROSSDESK_SIGNAL_INTERNAL_URL && internalToken
      ? new SignalAuthorityClient({
        baseUrl: env.CROSSDESK_SIGNAL_INTERNAL_URL,
        serviceToken: internalToken,
        caFile: env.CROSSDESK_SIGNAL_CA_FILE,
      })
      : null);
  const accountEnv = {
    ...env,
    CROSSDESK_INTERNAL_TOKEN: internalToken,
    CROSSDESK_REFRESH_PEPPER: refreshPepper,
    CROSSDESK_CHALLENGE_PEPPER: readSecretValue(env, 'CROSSDESK_CHALLENGE_PEPPER'),
  };
  const accounts = createAccountsApi({
    store,
    signalAuthority,
    env: accountEnv,
    sendEmail: dependencies.sendEmail,
  });
  const server = createServer((req, res) => {
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.url?.split('?')[0] === '/healthz' && ['GET', 'HEAD'].includes(req.method)) {
      const respond = (status, result) => {
        if (res.destroyed) return;
        res.writeHead(status, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(req.method === 'HEAD' ? undefined : JSON.stringify(result));
      };
      if (!signalAuthority) respond(503, { status: 'signal_authority_unconfigured' });
      else signalAuthority.verifyCapabilities()
        .then(() => respond(200, { status: 'ok' }))
        .catch(() => respond(503, { status: 'signal_authority_unavailable' }));
      return;
    }
    if (accounts.http(req, res)) return;
    res.writeHead(404, { 'Cache-Control': 'no-store' }).end();
  });

  let retryTimer = null;
  return {
    server,
    store,
    signalAuthority,
    async listen(port = Number(env.CROSSDESK_ACCOUNT_PORT || 8787), host = env.CROSSDESK_ACCOUNT_BIND || '127.0.0.1') {
      if (!signalAuthority) throw new Error('Configure CROSSDESK_SIGNAL_INTERNAL_URL and CROSSDESK_INTERNAL_TOKEN before starting the account service');
      await signalAuthority.verifyCapabilities();
      while (store.pendingSyncEvents(500).length) {
        const sync = await syncPendingAccountState(store, signalAuthority, 500);
        if (sync.lastError || sync.delivered === 0) {
          throw new Error(`Cannot reconcile account authorization state with CrossDesk Server: ${sync.lastError ?? 'no progress'}`);
        }
      }
      return new Promise((resolveListen, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          retryTimer = setInterval(() => {
            syncPendingAccountState(store, signalAuthority).catch(() => {});
          }, 2000);
          retryTimer.unref();
          resolveListen(server.address());
        });
      });
    },
    close() {
      if (retryTimer) clearInterval(retryTimer);
      return new Promise(resolveClose => {
        if (!server.listening) {
          store.close();
          resolveClose();
          return;
        }
        server.close(() => {
          store.close();
          resolveClose();
        });
      });
    },
  };
}

async function main() {
  const service = createCrossDeskAccountService();
  const address = await service.listen();
  process.stdout.write(`CrossDesk account service listening on ${address.address}:${address.port}\n`);
  const shutdown = async () => {
    await service.close();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => {
    process.stderr.write(`CrossDesk account service failed to start: ${error.message}\n`);
    process.exitCode = 1;
  });
}
