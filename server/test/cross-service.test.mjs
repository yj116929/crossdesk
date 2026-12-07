import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomBytes, sign as signEd25519 } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { createServer as createTcpServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import test from 'node:test';
import WebSocket from 'ws';
import { createAccountsApi } from '../server/accounts.mjs';
import { openAccountStore } from '../server/account-store.mjs';
import { SignalAuthorityClient } from '../server/signal-authority.mjs';

const fixture = process.env.CROSSDESK_ACCOUNT_TEST_FIXTURE;
const testRefreshPepper = randomBytes(32).toString('base64url');

async function freePort() {
  const server = createTcpServer();
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

test('Node account API and C++ authorization projections agree on bind, TURN and revoke', {
  skip: !fixture,
}, async () => {
  const directory = mkdtempSync(join(tmpdir(), 'crossdesk-account-sync-'));
  const certificate = join(directory, 'api.crossdesk.cn_bundle.crt');
  const privateKey = join(directory, 'api.crossdesk.cn.key');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', privateKey,
    '-out', certificate, '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { stdio: 'ignore' });

  const signalPort = await freePort();
  const accountPort = await freePort();
  const internalToken = 'crossdesk-account-sync-test-token-0001';
  const hostKeyPair = generateKeyPairSync('ed25519');
  const hostKeyDer = hostKeyPair.publicKey.export({ format: 'der', type: 'spki' });
  const hostPublicKey = hostKeyDer.subarray(hostKeyDer.length - 32).toString('hex');
  const controllerKeyPair = generateKeyPairSync('ed25519');
  const controllerKeyDer = controllerKeyPair.publicKey.export({ format: 'der', type: 'spki' });
  const controllerPublicKey = controllerKeyDer.subarray(controllerKeyDer.length - 32).toString('hex');
  const sameAccountControllerKeyPair = generateKeyPairSync('ed25519');
  const sameAccountControllerKeyDer = sameAccountControllerKeyPair.publicKey.export({ format: 'der', type: 'spki' });
  const sameAccountControllerPublicKey = sameAccountControllerKeyDer.subarray(sameAccountControllerKeyDer.length - 32).toString('hex');
  const bootstrapKeyPair = generateKeyPairSync('ed25519');
  const bootstrapKeyDer = bootstrapKeyPair.publicKey.export({ format: 'der', type: 'spki' });
  const bootstrapPublicKey = bootstrapKeyDer.subarray(bootstrapKeyDer.length - 32).toString('hex');
  const androidKeyPair = generateKeyPairSync('ed25519');
  const androidKeyDer = androidKeyPair.publicKey.export({ format: 'der', type: 'spki' });
  const androidPublicKey = androidKeyDer.subarray(androidKeyDer.length - 32).toString('hex');
  writeFileSync(join(directory, 'host-device-key.pem'),
    hostKeyPair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  const signalProcess = spawn(fixture, [
    String(signalPort), directory, '--seed-account-host', hostPublicKey, controllerPublicKey,
  ], {
    env: {
      ...globalThis.process.env,
      CROSSDESK_INTERNAL_TOKEN: internalToken,
      CROSSDESK_ICE_SERVERS: JSON.stringify([
        { urls: ['stun:stun.example.net:3478'] },
        { urls: ['turn:turn.example.net:3478?transport=udp', 'turn:turn.example.net:3478?transport=tcp'], shared_secret: randomBytes(32).toString('base64url') },
      ]),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  signalProcess.stdout.on('data', chunk => { output += chunk.toString(); });
  signalProcess.stderr.on('data', chunk => { output += chunk.toString(); });
  const signalAuthority = new SignalAuthorityClient({
    baseUrl: `https://127.0.0.1:${signalPort}`,
    serviceToken: internalToken,
    caFile: certificate,
    timeoutMs: 1000,
  });

  const store = openAccountStore(':memory:', { CROSSDESK_ADMIN_EMAIL: 'owner@example.com' });
  const owner = store.createAccount('owner@example.com');
  store.allowRegistration('member@example.com', owner.account_id);
  store.allowRegistration('controller@example.com', owner.account_id);
  store.allowRegistration('android@example.com', owner.account_id);
  const member = store.createAccount('member@example.com');
  const controllerAccount = store.createAccount('controller@example.com');
  const androidAccount = store.createAccount('android@example.com');
  const memberSession = store.createSession(member.account_id);
  const sameAccountControllerSession = store.createSession(member.account_id);
  const controllerSession = store.createSession(controllerAccount.account_id);
  const bootstrapSession = store.createSession(member.account_id);
  const androidSession = store.createSession(androidAccount.account_id);
  const bindInstallation = (accountId, keyPair, name, sessionId, clientType = 'desktop') => {
    const der = keyPair.publicKey.export({ format: 'der', type: 'spki' });
    const publicKey = der.subarray(der.length - 32).toString('hex');
    const challenge = store.createInstallationChallenge(accountId, {
      clientType, name, platform: 'linux', publicKey,
    });
    const signature = signEd25519(null, Buffer.from(challenge.transcript), keyPair.privateKey).toString('hex');
    return store.completeInstallationChallenge(accountId, {
      challengeId: challenge.challengeId, signature, sessionId,
    });
  };
  const installation = bindInstallation(
    member.account_id, hostKeyPair, 'C++ test host', memberSession.sessionId);
  const sameAccountControllerInstallation = bindInstallation(
    member.account_id, sameAccountControllerKeyPair, 'Same account controller',
    sameAccountControllerSession.sessionId, 'web');
  const controllerInstallation = bindInstallation(
    controllerAccount.account_id, controllerKeyPair, 'C++ test controller', controllerSession.sessionId, 'web');
  const androidInstallation = bindInstallation(
    androidAccount.account_id, androidKeyPair, 'C++ test Android controller', androidSession.sessionId, 'android');
  assert.equal(store.authenticate(memberSession.token).installationId, installation.installation_id);
  assert.equal(store.authenticate(controllerSession.token).installationId, controllerInstallation.installation_id);
  const ownerSession = store.createSession(owner.account_id);
  const api = createAccountsApi({
    store, signalAuthority,
    env: {
      CROSSDESK_REFRESH_PEPPER: testRefreshPepper,
      CROSSDESK_INTERNAL_TOKEN: internalToken,
    },
  });
  const accountServer = createHttpServer((req, res) => {
    if (!api.http(req, res)) res.writeHead(404).end();
  });
  let accountListening = false;
  const accountRequest = async (path, method = 'GET', body, accessToken = memberSession.token) => {
    const response = await fetch(`http://127.0.0.1:${accountPort}${path}`, {
      method,
      headers: {
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { response, body: await response.json() };
  };
  const sockets = [];
  const connectAndLogin = async (credential, keyPair = null, assertion = '', expectedError = '') => {
    const socket = new WebSocket(`wss://127.0.0.1:${signalPort}`, {
      rejectUnauthorized: false,
    });
    sockets.push(socket);
    const messages = [];
    const waiters = [];
    socket.on('message', data => {
      const message = JSON.parse(data.toString());
      messages.push(message);
      for (let index = waiters.length - 1; index >= 0; index--) {
        const waiter = waiters[index];
        if (waiter.predicate(message)) {
          waiters.splice(index, 1);
          clearTimeout(waiter.timer);
          waiter.resolve(message);
        }
      }
    });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const next = (predicate, afterMessageIndex = 0) => new Promise((resolve, reject) => {
      const previous = messages.slice(afterMessageIndex).find(predicate);
      if (previous) return resolve(previous);
      const waiter = { predicate, resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        const index = waiters.indexOf(waiter);
        if (index >= 0) waiters.splice(index, 1);
        reject(new Error(`Timed out waiting for signaling message. ${output}`));
      }, 8000);
      waiters.push(waiter);
    });
    const userId = credential.split('@')[0];
    if (keyPair) {
      const publicKey = keyPair.publicKey;
      const initial = {
        type: 'login', user_id: assertion ? '' : userId,
        device_key: { version: 1, public_key: publicKey },
        session_resume_version: 1, heartbeat_version: 1,
      };
      if (assertion) initial.account_assertion = assertion;
      socket.send(JSON.stringify(initial));
      const challenge = await next(message => message.type === 'login_challenge' ||
        (message.type === 'login' && message.status === 'fail'));
      if (challenge.type === 'login') {
        throw new Error(`C++ rejected the device-key login challenge with ${challenge.error_code ?? 'unknown error'}`);
      }
      const challengeUserId = challenge.user_id;
      const transcript = JSON.stringify([
        'crossdesk.device-login.v1', challengeUserId, publicKey, challenge.nonce,
      ]);
      const signature = signEd25519(null, Buffer.from(transcript), keyPair.privateKey).toString('hex');
      socket.send(JSON.stringify({
        type: 'login', user_id: challengeUserId,
        device_key: {
          version: 1,
          public_key: publicKey,
          nonce: challenge.nonce,
          signature,
        },
        session_resume_version: 1, heartbeat_version: 1,
      }));
    } else {
      socket.send(JSON.stringify({
        type: 'login', user_id: credential, session_resume_version: 1, heartbeat_version: 1,
      }));
    }
    const login = await next(message => message.type === 'login');
    if (expectedError) {
      assert.equal(login.status, 'fail');
      assert.equal(login.error_code, expectedError);
      return { socket, login, next, messages };
    }
    assert.equal(login.status, 'success', `C++ rejected completed login with ${login.error_code ?? 'unknown error'}`);
    return { socket, login, next, messages };
  };
  const connectAndExpectFailure = async ({ credential = '', keyPair = null, assertion = '', userId = null } = {}) => {
    const socket = new WebSocket(`wss://127.0.0.1:${signalPort}`, { rejectUnauthorized: false });
    sockets.push(socket);
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const response = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timed out waiting for login rejection. ${output}`)), 5000);
      socket.once('message', data => { clearTimeout(timer); resolve(JSON.parse(data.toString())); });
    });
    const request = { type: 'login', session_resume_version: 1 };
    if (keyPair) request.device_key = { version: 1, public_key: keyPair.publicKey };
    if (assertion) request.account_assertion = assertion;
    if (keyPair && assertion && userId === null) request.user_id = '';
    else request.user_id = userId ?? credential;
    socket.send(JSON.stringify(request));
    return response;
  };

  try {
    let info;
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      if (signalProcess.exitCode !== null) throw new Error(`C++ fixture exited early. ${output}`);
      try {
        info = await signalAuthority.verifyCapabilities();
        break;
      } catch {
        await new Promise(resolve => setTimeout(resolve, 100));
      }
    }
    assert.ok(info, `C++ capability check did not pass. ${output}`);
    assert.ok(info.capabilities.includes('account-assertions-v1'));
    assert.ok(info.capabilities.includes('same-account-passwordless-join-v1'));
    await new Promise(resolve => accountServer.listen(accountPort, '127.0.0.1', resolve));
    accountListening = true;
    const hostCredential = readFileSync(join(directory, 'account-test-host'), 'utf8');
    const controllerCredential = readFileSync(join(directory, 'account-test-controller'), 'utf8');
    const hostDeviceId = hostCredential.split('@')[0];
    const controllerDeviceId = controllerCredential.split('@')[0];
    assert.match(hostDeviceId, /^\d{9}$/);
    for (const [accountId, bound] of [
      [member.account_id, installation],
      [member.account_id, sameAccountControllerInstallation],
      [controllerAccount.account_id, controllerInstallation],
      [androidAccount.account_id, androidInstallation],
    ]) {
      await signalAuthority.applyInstallation({
        account_id: accountId,
        installation_id: bound.installation_id,
        public_key_fingerprint: bound.public_key_fingerprint,
        version: bound.authz_version,
        revoked: false,
        client_type: bound.client_type,
      });
    }
    await assert.rejects(signalAuthority.applyHostLink({
      account_id: member.account_id,
      installation_id: installation.installation_id,
      host_device_id: hostDeviceId,
      public_key_fingerprint: '0'.repeat(64),
      version: 1,
      revoked: false,
    }), error => error.statusCode === 409);

    const hostLinkPath = `/api/devices/${installation.installation_id}/host-links`;
    const controllerLinkPath = `/api/devices/${controllerInstallation.installation_id}/host-links`;
    const unauthorizedLink = await accountRequest(hostLinkPath, 'POST', { hostDeviceId }, '');
    assert.equal(unauthorizedLink.response.status, 401);

    const wrongInstallationLink = await accountRequest(
      controllerLinkPath, 'POST', { hostDeviceId }, memberSession.token);
    assert.equal(wrongInstallationLink.response.status, 403);
    assert.equal(wrongInstallationLink.body.error, 'installation_session_required');

    const link = await accountRequest(hostLinkPath, 'POST', { hostDeviceId });
    assert.equal(link.response.status, 200, JSON.stringify(link.body));
    assert.equal(link.body.version, 1);
    assert.equal(link.body.changed, true);
    const duplicateLink = await accountRequest(hostLinkPath, 'POST', { hostDeviceId });
    assert.equal(duplicateLink.response.status, 200);
    assert.equal(duplicateLink.body.version, 1);
    assert.equal(duplicateLink.body.changed, false);
    let devices = await accountRequest('/api/devices');
    assert.equal(devices.response.status, 200);
    assert.equal(devices.body.installations.length, 2);
    const linkedHost = devices.body.installations.find(item => item.installationId === installation.installation_id);
    assert.equal(linkedHost.hosts[0].id, hostDeviceId);
    const controllerDirectory = await accountRequest('/api/devices', 'GET', undefined, controllerSession.token);
    assert.deepEqual(controllerDirectory.body.installations[0].hosts, []);
    assert.equal(JSON.stringify(devices.body).includes('password_hash'), false);
    assert.equal(JSON.stringify(devices.body).includes('password_salt'), false);

    let turn = await signalAuthority.accountTurnAccess(member.account_id);
    assert.deepEqual({ version: turn.version, allowed: turn.allowed }, { version: 1, allowed: false });
    const assertionResponse = await accountRequest('/api/auth/signal-assertion', 'POST', {}, controllerSession.token);
    assert.equal(assertionResponse.response.status, 200);
    assert.ok(assertionResponse.body.expiresAt > Date.now());
    assert.ok(assertionResponse.body.expiresAt <= Date.now() + 120_000);
    assert.equal(typeof assertionResponse.body.assertion, 'string');
    const assertionClaims = JSON.parse(Buffer.from(
      assertionResponse.body.assertion.split('.')[0], 'base64url').toString('utf8'));
    assert.equal(assertionClaims.sub, controllerAccount.account_id);
    assert.equal(assertionClaims.installation_id, controllerInstallation.installation_id);
    assert.equal(assertionClaims.client_type, 'web');
    const expiredClaims = {
      ...assertionClaims,
      iat: Math.floor(Date.now() / 1000) - 180,
      exp: Math.floor(Date.now() / 1000) - 60,
      jti: randomBytes(24).toString('base64url'),
    };
    const expiredPayload = Buffer.from(JSON.stringify(expiredClaims)).toString('base64url');
    const expiredSignature = createHmac('sha256', internalToken)
      .update(`crossdesk.signal-assertion.v1.${expiredPayload}`).digest('base64url');
    const expiredLogin = await connectAndExpectFailure({
      keyPair: { publicKey: controllerPublicKey },
      assertion: `${expiredPayload}.${expiredSignature}`,
    });
    assert.equal(expiredLogin.error_code, 'ACCOUNT_ASSERTION_INVALID');

    const anonymousLogin = await connectAndExpectFailure({ credential: controllerCredential });
    assert.equal(anonymousLogin.error_code, 'ACCOUNT_AUTHENTICATION_REQUIRED');
    const unboundLogin = await connectAndExpectFailure({
      credential: controllerCredential,
      keyPair: { publicKey: controllerPublicKey },
    });
    assert.equal(unboundLogin.error_code, 'ACCOUNT_DEVICE_NOT_BOUND');
    const anonymousHostProvision = await connectAndExpectFailure({
      keyPair: { publicKey: bootstrapPublicKey },
    });
    assert.equal(anonymousHostProvision.error_code, 'ACCOUNT_DEVICE_NOT_BOUND');
    const forgedAccountLogin = await connectAndExpectFailure({
      keyPair: { publicKey: controllerPublicKey },
      assertion: assertionResponse.body.assertion,
      userId: 'forged-account-id',
    });
    assert.equal(forgedAccountLogin.error_code, 'ACCOUNT_ASSERTION_INVALID');

    const androidAssertion = await accountRequest(
      '/api/auth/signal-assertion', 'POST', {}, androidSession.token);
    assert.equal(androidAssertion.response.status, 200);
    const androidAssertionClaims = JSON.parse(Buffer.from(
      androidAssertion.body.assertion.split('.')[0], 'base64url').toString('utf8'));
    assert.equal(androidAssertionClaims.client_type, 'android');
    assert.equal(androidAssertionClaims.installation_id, androidInstallation.installation_id);
    const androidController = await connectAndLogin('', {
      publicKey: androidPublicKey,
      privateKey: androidKeyPair.privateKey,
    }, androidAssertion.body.assertion);
    assert.equal(androidController.login.user_id, `A-${androidInstallation.installation_id}`);
    androidController.socket.close();

    const bootstrapInstallation = bindInstallation(
      member.account_id, bootstrapKeyPair, 'New desktop host',
      bootstrapSession.sessionId, 'desktop');
    assert.equal(store.authenticate(bootstrapSession.token).installationId,
      bootstrapInstallation.installation_id);
    await signalAuthority.applyInstallation({
      account_id: member.account_id,
      installation_id: bootstrapInstallation.installation_id,
      public_key_fingerprint: bootstrapInstallation.public_key_fingerprint,
      version: bootstrapInstallation.authz_version,
      revoked: false,
      client_type: bootstrapInstallation.client_type,
    });
    const bootstrapAssertion = await accountRequest(
      '/api/auth/signal-assertion', 'POST', {}, bootstrapSession.token);
    assert.equal(bootstrapAssertion.response.status, 200);
    const newDesktopHost = await connectAndLogin('', {
      publicKey: bootstrapPublicKey,
      privateKey: bootstrapKeyPair.privateKey,
    }, bootstrapAssertion.body.assertion);
    assert.match(newDesktopHost.login.user_id, /^\d{9}@/);
    const newDesktopHostId = newDesktopHost.login.user_id.split('@')[0];
    const bootstrapLink = await accountRequest(
      `/api/devices/${bootstrapInstallation.installation_id}/host-links`, 'POST',
      { hostDeviceId: newDesktopHostId }, bootstrapSession.token);
    assert.equal(bootstrapLink.response.status, 200, JSON.stringify(bootstrapLink.body));
    const sameAccountAssertion = await accountRequest(
      '/api/auth/signal-assertion', 'POST', {}, sameAccountControllerSession.token);
    const sameAccountController = await connectAndLogin(hostCredential, {
      publicKey: sameAccountControllerPublicKey,
      privateKey: sameAccountControllerKeyPair.privateKey,
    }, sameAccountAssertion.body.assertion);
    assert.equal(sameAccountController.login.user_id,
      `A-${sameAccountControllerInstallation.installation_id}`);
    sameAccountController.socket.send(JSON.stringify({
      type: 'join_transmission',
      user_id: sameAccountController.login.user_id,
      transmission_id: `${newDesktopHostId}@`,
      request_id: 'same-account-passwordless',
    }));
    const sameAccountJoin = await newDesktopHost.next(message =>
      message.type === 'user_join_transmission' &&
      message.user_id === sameAccountController.login.user_id &&
      message.transmission_id === newDesktopHostId);
    assert.equal(sameAccountJoin.status, 'success',
      'a bound controller can join a same-account host without its device password');
    assert.ok(sameAccountJoin.delivery_id);
    sameAccountController.socket.send(JSON.stringify({
      type: 'user_leave_transmission',
      user_id: sameAccountController.login.user_id,
      transmission_id: newDesktopHostId,
    }));
    const sameAccountLeave = await newDesktopHost.next(message =>
      message.type === 'user_leave_transmission' &&
      message.user_id === sameAccountController.login.user_id);
    assert.equal(sameAccountLeave.transmission_id, newDesktopHostId);
    sameAccountController.socket.close();
    assert.deepEqual(
      (await signalAuthority.accountHostDevices(member.account_id))
        .map(device => device.host_device_id).sort(),
      [newDesktopHostId, hostDeviceId].sort());
    const bootstrapRemoval = await accountRequest(
      `/api/devices/${bootstrapInstallation.installation_id}`, 'DELETE', undefined,
      bootstrapSession.token);
    assert.equal(bootstrapRemoval.response.status, 200);
    await new Promise(resolve => {
      if (newDesktopHost.socket.readyState === WebSocket.CLOSED) return resolve();
      newDesktopHost.socket.once('close', resolve);
      setTimeout(resolve, 4000).unref();
    });
    assert.equal(newDesktopHost.socket.readyState, WebSocket.CLOSED);
    assert.deepEqual(
      (await signalAuthority.accountHostDevices(member.account_id))
        .map(device => device.host_device_id), [hostDeviceId]);
    const grant = await accountRequest(
      `/api/admin/accounts/${controllerAccount.account_id}/turn-access`, 'PUT', { enabled: true }, ownerSession.token);
    assert.equal(grant.response.status, 200);
    turn = await signalAuthority.accountTurnAccess(controllerAccount.account_id);
    assert.deepEqual({ version: turn.version, allowed: turn.allowed }, { version: 2, allowed: true });

    const host = await connectAndLogin(hostCredential, {
      publicKey: hostPublicKey,
      privateKey: hostKeyPair.privateKey,
    });
    const controller = await connectAndLogin(controllerCredential, {
      publicKey: controllerPublicKey,
      privateKey: controllerKeyPair.privateKey,
    }, assertionResponse.body.assertion);
    assert.match(controller.login.user_id, /^A-[\w-]{24}$/);
    const replayedAssertion = await connectAndLogin(controllerCredential, {
      publicKey: controllerPublicKey,
      privateKey: controllerKeyPair.privateKey,
    }, assertionResponse.body.assertion, 'ACCOUNT_ASSERTION_REPLAYED');
    controller.socket.send(JSON.stringify({
      type: 'join_transmission',
      user_id: controller.login.user_id,
      transmission_id: `${hostDeviceId}@`,
      request_id: 'cross-account-password-required',
    }));
    const passwordRequired = await controller.next(message =>
      message.type === 'user_join_transmission' &&
      message.request_id === 'cross-account-password-required');
    assert.equal(passwordRequired.status, 'failed');
    assert.equal(passwordRequired.error_code, 'PASSWORD_REQUIRED');
    controller.socket.send(JSON.stringify({
      type: 'join_transmission',
      user_id: controller.login.user_id,
      transmission_id: `${hostDeviceId}@incorrect`,
      request_id: 'cross-account-wrong-password',
    }));
    const incorrectPassword = await controller.next(message =>
      message.type === 'user_join_transmission' &&
      message.request_id === 'cross-account-wrong-password');
    assert.equal(incorrectPassword.status, 'failed');
    assert.equal(incorrectPassword.error_code, 'AUTHENTICATION_FAILED');
    controller.socket.send(JSON.stringify({
      type: 'join_transmission',
      user_id: controller.login.user_id,
      transmission_id: hostCredential,
      request_id: 'cross-account-password-authorized',
    }));
    const joinDelivery = await host.next(message =>
      message.type === 'user_join_transmission' && message.transmission_id === hostDeviceId);
    assert.equal(joinDelivery.status, 'success');
    const sessionTicket = await host.next(message =>
      message.type === 'session_ticket' && message.transmission_id === hostDeviceId);
    host.socket.send(JSON.stringify({
      type: 'session_report',
      transmission_id: hostDeviceId,
      guest_id: controller.login.user_id,
      token: sessionTicket.token,
      alive: true,
      route_generation: joinDelivery.route_generation,
      route: 'relay',
    }));
    assert.ok(joinDelivery.ice.servers.some(server =>
      (Array.isArray(server.urls) ? server.urls : [server.urls]).some(url => url.startsWith('turn:'))),
    'controller account TURN permission enables relay ICE for the host side');

    host.socket.send(JSON.stringify({
      type: 'offer', transmission_id: hostDeviceId, user_id: host.login.user_id,
      remote_user_id: controller.login.user_id, sdp: 'test-offer',
    }));
    const forwardedOffer = await controller.next(message => message.type === 'offer');
    assert.ok(forwardedOffer.ice.servers.some(server =>
      (Array.isArray(server.urls) ? server.urls : [server.urls]).some(url => url.startsWith('turn:'))),
    'controller side also receives TURN ICE when the host account is not authorized');

    const grantHostTurn = await accountRequest(
      `/api/admin/accounts/${member.account_id}/turn-access`, 'PUT', { enabled: true }, ownerSession.token);
    assert.equal(grantHostTurn.response.status, 200);
    turn = await signalAuthority.accountTurnAccess(member.account_id);
    assert.deepEqual({ version: turn.version, allowed: turn.allowed }, { version: 2, allowed: true });

    const revokeTurn = await accountRequest(
      `/api/admin/accounts/${controllerAccount.account_id}/turn-access`, 'PUT', { enabled: false }, ownerSession.token);
    assert.equal(revokeTurn.response.status, 200);
    turn = await signalAuthority.accountTurnAccess(controllerAccount.account_id);
    assert.deepEqual({ version: turn.version, allowed: turn.allowed }, { version: 3, allowed: false });
    const hostAuthorizedResponseStart = controller.messages.length;
    controller.socket.send(JSON.stringify({
      type: 'turn_credentials', transmission_id: hostDeviceId,
    }));
    const hostAuthorizedRefresh = await controller.next(
      message => message.type === 'turn_credentials', hostAuthorizedResponseStart);
    assert.equal(hostAuthorizedRefresh.status, 'success');
    assert.ok(hostAuthorizedRefresh.turn);
    const revokeHostTurn = await accountRequest(
      `/api/admin/accounts/${member.account_id}/turn-access`, 'PUT', { enabled: false }, ownerSession.token);
    assert.equal(revokeHostTurn.response.status, 200);
    turn = await signalAuthority.accountTurnAccess(member.account_id);
    assert.deepEqual({ version: turn.version, allowed: turn.allowed }, { version: 3, allowed: false });
    await Promise.all([host.socket, controller.socket].map(socket => new Promise(resolve => {
      if (socket.readyState === WebSocket.CLOSED) return resolve();
      socket.once('close', resolve);
      setTimeout(resolve, 4000).unref();
    })));
    assert.equal(host.socket.readyState, WebSocket.CLOSED,
      'loss of the final TURN grant terminates the active session');
    assert.equal(controller.socket.readyState, WebSocket.CLOSED);

    const controllerRemoval = await accountRequest(
      `/api/devices/${controllerInstallation.installation_id}`, 'DELETE', undefined, controllerSession.token);
    assert.equal(controllerRemoval.response.status, 200);
    const revokedControllerAssertion = await connectAndExpectFailure({
      keyPair: { publicKey: controllerPublicKey },
      assertion: assertionResponse.body.assertion,
    });
    assert.equal(revokedControllerAssertion.error_code, 'ACCOUNT_INSTALLATION_REVOKED');
    await assert.rejects(signalAuthority.applyInstallation({
      account_id: controllerAccount.account_id,
      installation_id: controllerInstallation.installation_id,
      public_key_fingerprint: controllerInstallation.public_key_fingerprint,
      version: 1,
      revoked: false,
      client_type: 'web',
    }), error => error.statusCode === 409);
    await signalAuthority.applyInstallation({
      account_id: controllerAccount.account_id,
      installation_id: controllerInstallation.installation_id,
      public_key_fingerprint: controllerInstallation.public_key_fingerprint,
      version: 2,
      revoked: true,
      client_type: 'web',
    });
    assert.equal(host.socket.readyState, WebSocket.CLOSED);
    assert.equal(controller.socket.readyState, WebSocket.CLOSED);

    const removal = await accountRequest(`/api/devices/${installation.installation_id}`, 'DELETE');
    assert.equal(removal.response.status, 200);
    assert.equal(store.authenticate(memberSession.token), null);
    devices = await accountRequest('/api/devices', 'GET', undefined, ownerSession.token);
    assert.deepEqual(devices.body.installations, []);
    assert.deepEqual(await signalAuthority.accountHostDevices(member.account_id), []);
    assert.deepEqual(
      (await signalAuthority.accountHostDevices(controllerAccount.account_id))
        .map(device => device.host_device_id), []);
    await assert.rejects(signalAuthority.applyHostLink({
      account_id: member.account_id,
      installation_id: installation.installation_id,
      host_device_id: hostDeviceId,
      public_key_fingerprint: installation.public_key_fingerprint,
      version: 1,
      revoked: false,
    }), error => error.statusCode === 409);
    await assert.rejects(signalAuthority.applyTurnAccess({
      account_id: controllerAccount.account_id, version: 2, allowed: true,
    }), error => error.statusCode === 409);
    assert.equal(store.pendingSyncEvents().length, 0);
    await Promise.all([host.socket, controller.socket].map(socket => new Promise(resolve => {
      if (socket.readyState === WebSocket.CLOSED) return resolve();
      socket.once('close', resolve);
      setTimeout(resolve, 4000).unref();
    })));
    assert.equal(host.socket.readyState, WebSocket.CLOSED);
    assert.equal(controller.socket.readyState, WebSocket.CLOSED);

    const revokedReconnect = new WebSocket(`wss://127.0.0.1:${signalPort}`, {
      rejectUnauthorized: false,
    });
    sockets.push(revokedReconnect);
    await new Promise((resolve, reject) => {
      revokedReconnect.once('open', resolve);
      revokedReconnect.once('error', reject);
    });
    const rejectedLogin = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Revoked host did not receive a login rejection')), 5000);
      revokedReconnect.once('message', data => {
        clearTimeout(timer);
        resolve(JSON.parse(data.toString()));
      });
    });
    revokedReconnect.send(JSON.stringify({
      type: 'login',
      user_id: hostDeviceId,
      device_key: { version: 1, public_key: hostPublicKey },
      session_resume_version: 1,
    }));
    const rejection = await rejectedLogin;
    assert.equal(rejection.type, 'login');
    assert.equal(rejection.status, 'fail');
    assert.equal(rejection.error_code, 'ACCOUNT_DEVICE_REVOKED');
  } finally {
    if (accountListening) await new Promise(resolve => accountServer.close(resolve));
    for (const socket of sockets) {
      if (socket.readyState !== WebSocket.CLOSED) socket.terminate();
    }
    store.close();
    if (signalProcess.exitCode === null) signalProcess.kill('SIGTERM');
    await new Promise(resolve => {
      if (signalProcess.exitCode !== null) return resolve();
      signalProcess.once('exit', resolve);
      setTimeout(() => {
        if (signalProcess.exitCode === null) signalProcess.kill('SIGKILL');
        resolve();
      }, 5000).unref();
    });
    rmSync(directory, { recursive: true, force: true });
  }
});
