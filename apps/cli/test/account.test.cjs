'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { AccountClient } = require('../npm/account.cjs');

const previousFetch = global.fetch;
const credentials = new Map();
function fakeKeyring() {
  return (account, purpose) => {
    const key = `${account}/${purpose}`;
    return Promise.resolve({
      getPassword: async () => credentials.get(key) ?? null,
      setPassword: async (value) => credentials.set(key, value),
      deletePassword: async () => credentials.delete(key),
    });
  };
}
function response(status, value) {
  return { ok: status >= 200 && status < 300, status, json: async () => value };
}

test.afterEach(() => {
  global.fetch = previousFetch;
  credentials.clear();
});

test('parallel expired-session callers share one refresh-token rotation', async () => {
  const client = new AccountClient('https://accounts.example', '/test/cli.json', fakeKeyring());
  client.refreshToken = 'refresh-old';
  let calls = 0;
  global.fetch = async (_url, options) => {
    calls++;
    assert.equal(options.method, 'POST');
    assert.deepEqual(JSON.parse(options.body), { refreshToken: 'refresh-old' });
    await new Promise((resolve) => setTimeout(resolve, 15));
    return response(200, {
      accessToken: 'access-next',
      refreshToken: 'refresh-next',
      expiresAt: Date.now() + 900000,
      installationId: 'abcdefghijklmnopqrstuvwx',
      user: { id: 'account-1', email: 'user@example.com', admin: false },
    });
  };

  await Promise.all([client.refresh(), client.refresh(), client.refresh()]);

  assert.equal(calls, 1);
  assert.equal(client.accessToken, 'access-next');
  assert.equal(client.refreshToken, 'refresh-next');
  assert.equal(await credentials.get('session/refresh'), 'refresh-next');
});

test('signaling credentials use a short assertion and the bound installation key', async () => {
  const privateKey = 'ed25519-private-key-from-keychain';
  const client = new AccountClient('https://accounts.example', '/test/cli.json', async () => ({
    getPassword: async () => JSON.stringify({ privateKey, publicKey: 'a'.repeat(64) }),
    setPassword: async () => {},
    deletePassword: async () => {},
  }));
  client.user = { id: 'account-1', email: 'user@example.com', admin: false };
  client.installationId = 'abcdefghijklmnopqrstuvwx';
  client.refreshToken = 'refresh';
  client.accessToken = 'access';
  client.expiresAt = Date.now() + 60000;
  global.fetch = async (_url, options) => {
    assert.equal(options.headers.authorization, 'Bearer access');
    assert.deepEqual(JSON.parse(options.body), {});
    return response(200, { assertion: 'signed-assertion', expiresAt: Date.now() + 120000 });
  };

  assert.deepEqual(await client.signalLoginCredentials(), {
    assertion: 'signed-assertion',
    installation_id: 'abcdefghijklmnopqrstuvwx',
    public_key: 'a'.repeat(64),
    private_key: privateKey,
  });
});

test('account directory identifies owned host devices for passwordless join UX', async () => {
  const client = new AccountClient('https://accounts.example', '/test/cli.json', fakeKeyring());
  client.user = { id: 'account-1', email: 'user@example.com', admin: false };
  client.installationId = 'abcdefghijklmnopqrstuvwx';
  client.refreshToken = 'refresh';
  client.accessToken = 'access';
  client.expiresAt = Date.now() + 60000;
  global.fetch = async (url, options) => {
    assert.match(String(url), /\/api\/devices$/);
    assert.equal(options.headers.authorization, 'Bearer access');
    return response(200, { installations: [
      { installationId: client.installationId,
        hosts: [{ id: '123456789' }, { id: '987654321' }] },
    ] });
  };

  assert.equal(await client.ownsHostDevice('123456789'), true);
  assert.equal(await client.ownsHostDevice('111111111'), false);
});

test('temporary account-service failures retain the refresh credential', async () => {
  const client = new AccountClient('https://accounts.example', '/test/cli.json', fakeKeyring());
  credentials.set('session/refresh', 'refresh-still-valid');
  global.fetch = async () => response(503, { error: 'account_service_unavailable' });

  await assert.rejects(client.restore(), { code: 'account_service_unavailable' });

  assert.equal(client.refreshToken, 'refresh-still-valid');
  assert.equal(await credentials.get('session/refresh'), 'refresh-still-valid');
});
