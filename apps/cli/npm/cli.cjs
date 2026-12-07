#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline/promises');
const { Writable } = require('node:stream');
const platforms = require('./platforms.json');
const { name: launcherPackage, version } = require('../package.json');
const { AccountClient, AccountError, authenticateInteractively } = require('./account.cjs');

function configPath() {
  const root = process.platform === 'win32'
    ? (process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'))
    : (process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'));
  return path.join(root, 'crossdesk', 'cli', 'account.json');
}

function readConfig() {
  try {
    const value = JSON.parse(fs.readFileSync(configPath(), 'utf8'));
    return value && typeof value.account_api_url === 'string' ? value : {};
  } catch (error) {
    if (error.code === 'ENOENT') return {};
    throw new AccountError('CONFIG_INVALID');
  }
}

function saveConfig(value) {
  const file = configPath();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  if (process.platform !== 'win32') fs.chmodSync(file, 0o600);
}

function prompt() {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new AccountError('LOGIN_REQUIRES_TERMINAL');
  let hidden = false;
  const output = new Writable({
    write(chunk, _encoding, done) {
      if (!hidden) process.stdout.write(chunk);
      done();
    },
  });
  const readline = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
  return {
    readline,
    async ask(label) { return (await readline.question(label)).trim(); },
    async secret(label) {
      hidden = true;
      process.stdout.write(label);
      try {
        return Buffer.from(await readline.question(''));
      } finally {
        hidden = false;
        process.stdout.write('\n');
      }
    },
  };
}

function extractAccountUrl(args) {
  const index = args.indexOf('--account-api-url');
  if (index < 0) return '';
  if (!args[index + 1]) throw new AccountError('ACCOUNT_SERVICE_URL_REQUIRED');
  const [url] = args.splice(index, 2);
  return url;
}

function extractNativeBinary(args) {
  const index = args.indexOf('--native-binary');
  if (index < 0) return process.env.CROSSDESK_NATIVE_BINARY || '';
  if (!args[index + 1]) throw new AccountError('NATIVE_BINARY_REQUIRED');
  const [, binary] = args.splice(index, 2);
  return binary;
}

async function accountContext(explicitUrl, interactive) {
  const config = readConfig();
  let url = explicitUrl || process.env.CROSSDESK_ACCOUNT_API_URL || config.account_api_url || '';
  if (!url && interactive) {
    const ui = prompt();
    try {
      url = await ui.ask('账号服务 HTTPS 地址：');
    } finally {
      ui.readline.close();
    }
  }
  if (!/^https:\/\//i.test(url)) throw new AccountError('ACCOUNT_SERVICE_URL_REQUIRED');
  if (config.account_api_url !== url) saveConfig({ ...config, account_api_url: url });
  const client = new AccountClient(url, configPath());
  await client.restore();
  return client;
}

async function signIn(client) {
  const ui = prompt();
  try {
    await authenticateInteractively(client, ui.ask, ui.secret);
  } finally {
    ui.readline.close();
  }
}

async function ensureSignedIn(client, allowPrompt) {
  if (client.refreshToken) return;
  if (!allowPrompt) throw new AccountError('ACCOUNT_LOGIN_REQUIRED');
  await signIn(client);
  if (!client.refreshToken) throw new AccountError('ACCOUNT_LOGIN_REQUIRED');
}

async function accountAdmin(client) {
  const ui = prompt();
  try {
    while (true) {
      process.stdout.write('\n账号管理\n1. 账号分页\n2. 注册白名单\n3. 修改 TURN 权限\n4. 禁用账号\n0. 返回\n');
      const choice = await ui.ask('选择：');
      if (choice === '0') return;
      if (choice === '1') {
        const page = Number(await ui.ask('页码 [1]：')) || 1;
        process.stdout.write(`${JSON.stringify(await client.adminAccounts(page), null, 2)}\n`);
      } else if (choice === '2') {
        process.stdout.write(`${JSON.stringify(await client.registrationEmails(), null, 2)}\n`);
        const operation = (await ui.ask('白名单操作 [allow/remove，留空返回]：')).toLowerCase();
        if (!operation) continue;
        if (!['allow', 'remove'].includes(operation)) throw new AccountError('INVALID_ARGUMENT');
        const email = await ui.ask('邮箱：');
        await client.setRegistrationEmail(email, operation === 'allow');
        process.stdout.write('白名单已更新。\n');
      } else if (choice === '3') {
        const accountId = await ui.ask('账号 ID：');
        const enabled = (await ui.ask('启用 TURN？[y/N]：')).toLowerCase() === 'y';
        await client.setTurnAccess(accountId, enabled);
        process.stdout.write('TURN 权限已更新。\n');
      } else if (choice === '4') {
        const accountId = await ui.ask('账号 ID：');
        if ((await ui.ask('确认禁用此账号？输入 yes：')) === 'yes') {
          await client.disableAccount(accountId);
          process.stdout.write('账号已禁用。\n');
        }
      } else {
        throw new AccountError('INVALID_ARGUMENT');
      }
    }
  } finally {
    ui.readline.close();
  }
}

function isConnectionCommand(args) {
  if (['bridge', 'agent'].includes(args[0])) return true;
  if (args[0] === 'view') return true;
  return /^\d{9}$/.test(args[0] || '');
}

async function main() {
  const args = process.argv.slice(2);
  const explicitAccountUrl = extractAccountUrl(args);
  const nativeOverride = extractNativeBinary(args);
  const accountCommands = ['account-login', 'account-logout', 'account-devices', 'account-remove-device', 'account-admin'];
  const accountCommand = accountCommands.includes(args[0]) ? args.shift() : '';
  if (accountCommand) {
    const interactive = accountCommand !== 'account-devices' && accountCommand !== 'account-remove-device';
    const account = await accountContext(explicitAccountUrl, interactive);
    if (accountCommand === 'account-login') {
      if (account.refreshToken) {
        const ui = prompt();
        try {
          const switchAccount = (await ui.ask(`已登录 ${account.user?.email || ''}。切换账号？[y/N]：`)).toLowerCase() === 'y';
          if (!switchAccount) return;
        } finally {
          ui.readline.close();
        }
        await account.revokeCurrentInstallation();
      }
      await signIn(account);
      if (account.refreshToken) process.stdout.write(`账号已登录：${account.user?.email || ''}\n`);
      return;
    }
    await ensureSignedIn(account, interactive);
    if (accountCommand === 'account-logout') {
      await account.logout();
      process.stdout.write('账号已退出。\n');
    } else if (accountCommand === 'account-devices') {
      process.stdout.write(`${JSON.stringify(await account.devices(), null, 2)}\n`);
    } else if (accountCommand === 'account-remove-device') {
      const installationId = args[0];
      if (!installationId) throw new AccountError('INSTALLATION_ID_REQUIRED');
      await account.removeDevice(installationId);
      process.stdout.write('设备授权已撤销。\n');
    } else {
      await accountAdmin(account);
    }
    return;
  }

  let binary;
  if (nativeOverride) {
    binary = path.resolve(nativeOverride);
  } else {
    const target = `${process.platform}-${process.arch}`;
    const platform = platforms[target];
    if (!platform) {
      throw new Error(`No crossdesk-cli build for ${target}. Supported targets: ${Object.keys(platforms).join(', ')}.`);
    }
    if (process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime) {
      throw new Error('This release requires glibc Linux. Alpine/musl needs a separate native build.');
    }
    const packageName = platform.packageName;
    let manifestPath;
    try {
      manifestPath = require.resolve(`${packageName}/package.json`);
    } catch {
      throw new Error(`Missing ${packageName}@${version}. Install with optional dependencies enabled; this platform's package must be published before ${launcherPackage}.`);
    }
    if (require(manifestPath).version !== version) {
      throw new Error(`Expected ${packageName}@${version}; reinstall matching package versions.`);
    }
    binary = path.join(path.dirname(manifestPath), 'bin', process.platform === 'win32' ? 'crossdesk-cli.exe' : 'crossdesk-cli');
  }
  fs.accessSync(binary, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
  // Hosts such as Pi should spawn the native path directly, retaining descriptor
  // inheritance and control of the process lifetime without an npm intermediary.
  if (args.length === 1 && args[0] === '--print-binary-path') {
    process.stdout.write(`${binary}\n`);
    return;
  }
  let accountAuth;
  let accountHostAuthorized = false;
  if (isConnectionCommand(args)) {
    const account = await accountContext(explicitAccountUrl, true);
    await ensureSignedIn(account, true);
    accountAuth = await account.signalLoginCredentials();
    const target = args[0] === 'view' ? args[1] : args[0];
    if (/^[0-9]{9}$/.test(target || ''))
      accountHostAuthorized = await account.ownsHostDevice(target);
  }
  const stdio = ['inherit', 'inherit', 'inherit'];
  if (args[0] === 'bridge' || args[0] === 'agent') {
    for (const [option, fallback] of [['--password-fd', 3]]) {
      const index = args.lastIndexOf(option);
      const fd = index === -1 ? fallback : Number(args[index + 1]);
      if (Number.isInteger(fd) && fd >= 3 && fd <= 1024) {
        try {
          const stat = fs.fstatSync(fd);
          if (stat.isFIFO() || stat.isSocket() || stat.isFile()) {
            while (stdio.length <= fd) stdio.push('ignore');
            stdio[fd] = fd;
          }
        } catch { /* Native code reports unavailable descriptors. */ }
      }
    }
  }
  if (accountAuth) {
    if (args.includes('--account-auth-fd')) throw new AccountError('INVALID_ARGUMENT');
    while (stdio.length <= 4) stdio.push('ignore');
    stdio[4] = 'pipe';
    args.push('--account-auth-fd', '4');
  }
  if (accountHostAuthorized) args.push('--account-host-authorized');
  const child = spawn(binary, args, { stdio, shell: false });
  if (accountAuth) {
    const serialized = Buffer.from(`${JSON.stringify(accountAuth)}\n`);
    accountAuth.private_key = '';
    accountAuth.assertion = '';
    child.stdio[4].end(serialized, () => serialized.fill(0));
  }
  const handlers = new Map();
  if (process.platform !== 'win32') {
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
      const handler = () => { if (child.exitCode === null) child.kill(signal); };
      handlers.set(signal, handler);
      process.on(signal, handler);
    }
  } else {
    // Console Ctrl+C is delivered to both processes. Do not terminate the native
    // child before it has restored console modes.
    const handler = () => {};
    handlers.set('SIGINT', handler);
    process.on('SIGINT', handler);
  }
  const cleanup = () => {
    for (const [signal, handler] of handlers) process.removeListener(signal, handler);
  };
  child.once('error', (error) => {
    cleanup();
    process.stderr.write(`crossdesk-cli: cannot start native program (${error.code || 'unknown error'}).\n`);
    process.exitCode = 1;
  });
  child.once('exit', (code, signal) => {
    cleanup();
    if (signal && process.platform !== 'win32') process.kill(process.pid, signal);
    else process.exitCode = code ?? 1;
  });
}

main().catch((error) => {
  const code = error instanceof AccountError ? error.code : 'INTERNAL_ERROR';
  process.stderr.write(`crossdesk-cli: ${code}\n`);
  process.exitCode = 1;
});
