#!/usr/bin/env node
import { parseArgs } from "node:util";
import { VERSION } from "./version.js";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import {
  serveStdio,
  StdioServerTransport,
} from "@modelcontextprotocol/server/stdio";
import { DeviceStore, type Device } from "./store.js";
import { Sessions } from "./sessions.js";
import { BrowserPanel, pairBrowser, openURL } from "./browser.js";
import { createServer } from "./server.js";
import { TerminalPanel } from "./terminal.js";
import { terminalView } from "./terminal-view.js";
import { AccountClient } from "./account.js";
import {
  panel,
  browserLaunch,
  parse,
  Failure,
  failure,
  uiConnect,
  videoOptions,
  unlockPassword,
  type Panel,
} from "./common.js";

async function setup(store: DeviceStore, view?: string, account?: AccountClient) {
  if (!process.stdin.isTTY || !process.stdout.isTTY)
    throw new Failure("SETUP_REQUIRES_TERMINAL");
  if (view) {
    const url = await pairBrowser(store.directory, view);
    if (!url) throw new Failure("PANEL_NOT_FOUND");
    if (await openURL(url)) process.stdout.write("浏览器配对入口已打开。\n");
    else
      process.stdout.write(
        `请在本机浏览器打开下方一次性链接（60 秒有效，不要发送到聊天）：\n${url}\n`,
      );
    return;
  }
  let hidden = false;
  const output = new Writable({
    write(chunk, _encoding, done) {
      if (!hidden) process.stdout.write(chunk);
      done();
    },
  });
  const rl = createInterface({
    input: process.stdin,
    output,
    terminal: true,
    historySize: 0,
  });
  const question = async (label: string) => (await rl.question(label)).trim();
  try {
    const config = await store.config();
    process.stdout.write(
      "CrossDesk MCP · 本地设备配置\n密码只保存到系统凭据库，不写入设备配置。\n",
    );
    const configuredAccountURL = await store.accountApiUrl();
    const accountURL = (await question(`账号服务 HTTPS 地址 [${configuredAccountURL}]：`)) || configuredAccountURL;
    if (accountURL) await store.setAccountApiUrl(accountURL);
    const setupAccount = accountURL ? new AccountClient(store, accountURL) : undefined;
    if (setupAccount) {
      let restoreError: unknown;
      try { await setupAccount.restore(); }
      catch (error) {
        restoreError = error;
        if ((error as { retryable?: boolean }).retryable) throw error;
      }
      if (setupAccount.hasStoredSession && !setupAccount.signedIn)
        throw restoreError ?? new Failure("ACCOUNT_SESSION_UNAVAILABLE", false, true);
      if (!setupAccount.signedIn) await accountLogin(setupAccount, rl, question, () => { hidden = true; }, () => { hidden = false; });
    }
    const name = await question("设备别名：");
    const previous = config.devices.find((d) => d.alias === name);
    const device = previous?.device_id ?? (await question("9 位设备 ID："));
    const server =
      previous?.server ??
      ((await question(`服务器 [${config.server}]：`)) || config.server);
    const port =
      previous?.port ??
      Number((await question(`端口 [${config.port}]：`)) || config.port);
    const permission = await question(
      "允许未来自动连接？[n / observe / control]：",
    );
    const environment = await question(
      "使用现有密码环境变量（留空使用系统凭据库）：",
    );
    let password: string | undefined;
    const ownAccountDevice = setupAccount && await setupAccount.ownsHostDevice(device);
    if (!environment && !ownAccountDevice) {
      hidden = true;
      process.stdout.write("访问密码（隐藏输入，可为空）：");
      try {
        password = await rl.question("");
      } finally {
        hidden = false;
        process.stdout.write("\n");
      }
    } else if (ownAccountDevice) {
      password = "";
    }
    parse(uiConnect, {
      device_id: device,
      label: name,
      server,
      port,
      password,
    });
    const d: Device = {
      alias: name,
      device_id: device,
      server,
      port,
      ...(permission === "observe" || permission === "control"
        ? { authorization: permission }
        : {}),
      ...(environment
        ? { credential: "environment", environment_variable: environment }
        : {}),
      ...(previous?.unlock_credential ? {
        unlock_credential: previous.unlock_credential,
        unlock_environment_variable: previous.unlock_environment_variable,
      } : {}),
    };
    let unlockSecret: string | undefined;
    if ((await question("配置锁屏密码，供 Agent 后续自动解锁？[y/N]：")).toLowerCase() === "y") {
      const variable = await question("锁屏密码环境变量名称（留空使用系统凭据库）：");
      if (variable) {
        d.unlock_credential = "environment";
        d.unlock_environment_variable = variable;
      } else {
        hidden = true;
        process.stdout.write("系统锁屏密码（隐藏输入）：");
        try { unlockSecret = parse(unlockPassword, await rl.question("")); }
        finally { hidden = false; process.stdout.write("\n"); }
      }
    }
    await store.save(d, password || undefined, unlockSecret);
    password = undefined;
    unlockSecret = undefined;
    process.stdout.write(
      "已保存。Agent 可调用 crossdesk_list_devices；自动连接仍需有效授权和凭据。\n",
    );
  } finally {
    hidden = false;
    rl.close();
  }
}

async function accountLogin(account: AccountClient, rl: ReturnType<typeof createInterface>,
  question: (label: string) => Promise<string>, hide: () => void, show: () => void) {
  const flow = (await question("账号操作 [login/register/reset]：")).toLowerCase() || "login";
  if (!["login", "register", "reset"].includes(flow)) throw new Failure("INVALID_ARGUMENT");
  const email = await question("账号邮箱：");
  if (flow === "login") {
    hide(); process.stdout.write("账号密码（隐藏输入）：");
    let password: string;
    try { password = await rl.question(""); } finally { show(); process.stdout.write("\n"); }
    try { await account.passwordLogin(email, password); }
    finally { password = ""; }
    process.stdout.write("账号已登录，设备授权保存在系统凭据库。\n");
    return;
  }
  const start = flow === "register"
    ? await account.startRegistration(email) as { challengeId?: string }
    : await account.startPasswordReset(email) as { challengeId?: string };
  if (!start.challengeId) throw new Failure("CHALLENGE_INVALID");
  hide(); process.stdout.write("邮箱验证码（隐藏输入）：");
  let code: string;
  try { code = await rl.question(""); } finally { show(); process.stdout.write("\n"); }
  try {
    if (flow === "register") {
      hide(); process.stdout.write("设置账号密码（隐藏输入）：");
      let password: string;
      try { password = await rl.question(""); } finally { show(); process.stdout.write("\n"); }
      try { await account.finishRegistration(email, password, start.challengeId, code); }
      finally { password = ""; }
    } else {
      hide(); process.stdout.write("新账号密码（隐藏输入）：");
      let password: string;
      try { password = await rl.question(""); } finally { show(); process.stdout.write("\n"); }
      try { await account.finishPasswordReset(start.challengeId, code, password); }
      finally { password = ""; }
    }
  } finally { code = ""; }
  if (flow === "reset") process.stdout.write("密码已重置。请再次运行 account-login 选择 login。\n");
  else process.stdout.write("账号已登录，设备授权保存在系统凭据库。\n");
}
async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    strict: true,
    options: {
      stdio: { type: "boolean" },
      panel: { type: "string" },
      "browser-launch": { type: "string" },
      "video-path": { type: "string" },
      "video-decoder": { type: "string" },
      "config-dir": { type: "string" },
      "account-api-url": { type: "string" },
      "native-binary": { type: "string" },
      "open-panel": { type: "boolean" },
      view: { type: "string" },
      "cell-aspect": { type: "string" },
      help: { type: "boolean" },
      version: { type: "boolean" },
    },
  });
  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (values.help || !positionals.length) {
    process.stdout.write(
      "crossdesk-mcp serve --stdio [--panel auto|apps|browser|terminal|off] [--browser-launch auto|host|system] [--account-api-url https://accounts.example] [--config-dir directory]\ncrossdesk-mcp account-login [--account-api-url https://accounts.example] (interactive email/password, refresh token in OS keychain)\ncrossdesk-mcp view --view VIEW_ID [--config-dir directory] [--cell-aspect 0.5]\ncrossdesk-mcp setup [--account-api-url https://accounts.example] [--config-dir directory]\ncrossdesk-mcp setup --open-panel --view VIEW_ID [--config-dir directory]\nDevelopment: --native-binary /absolute/path/to/crossdesk-cli\n",
    );
    return;
  }
  if (positionals.length !== 1 || !["serve", "setup", "view", "account-login"].includes(positionals[0]!))
    throw new Failure("INVALID_COMMAND");
  const store = new DeviceStore(
    values["config-dir"] ?? process.env.CROSSDESK_MCP_CONFIG_DIR,
  );
  await store.initialize();
  if (values["account-api-url"]) await store.setAccountApiUrl(values["account-api-url"]);
  if (positionals[0] === "account-login") {
    if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Failure("LOGIN_REQUIRES_TERMINAL");
    const accountURL = (await store.accountApiUrl()) || process.env.CROSSDESK_ACCOUNT_API_URL || "";
    if (!accountURL) throw new Failure("ACCOUNT_SERVICE_URL_REQUIRED");
    const login = new AccountClient(store, accountURL);
    let restoreError: unknown;
    try { await login.restore(); }
    catch (error) {
      restoreError = error;
      if ((error as { retryable?: boolean }).retryable) throw error;
    }
    if (login.signedIn) {
      let hidden = false;
      const output = new Writable({ write(chunk, _encoding, done) { if (!hidden) process.stdout.write(chunk); done(); } });
      const rl = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
      try {
        const switchAccount = (await rl.question(`已登录 ${login.user?.email ?? ""}。切换账号？[y/N]：`)).trim().toLowerCase() === "y";
        if (!switchAccount) return;
      } finally { rl.close(); }
      await login.revokeCurrentInstallation();
    } else if (login.hasStoredSession) {
      throw restoreError ?? new Failure("ACCOUNT_SESSION_UNAVAILABLE", false, true);
    }
    if (!login.signedIn) {
      let hidden = false;
      const output = new Writable({ write(chunk, _encoding, done) { if (!hidden) process.stdout.write(chunk); done(); } });
      const rl = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
      const question = async (label: string) => (await rl.question(label)).trim();
      try { await accountLogin(login, rl, question, () => { hidden = true; }, () => { hidden = false; }); }
      finally { hidden = false; rl.close(); }
    }
    process.stdout.write(`账号已登录：${login.user?.email ?? ""}\n`);
    return;
  }
  if (positionals[0] === "view") {
    if (!values.view) throw new Failure("VIEW_REQUIRED");
    await terminalView(store.directory, values.view, Number(values["cell-aspect"] ?? 0.5));
    return;
  }
  if (positionals[0] === "setup") {
    if (values["open-panel"] && !values.view)
      throw new Failure("VIEW_REQUIRED");
    await setup(store, values["open-panel"] ? values.view : undefined);
    return;
  }
  if (!values.stdio) throw new Failure("STDIO_REQUIRED");
  const config = await store.config();
  const policy: Panel = parse(
    panel,
    values.panel ?? config.panel,
  );
  const launch = parse(browserLaunch, values["browser-launch"] ?? "auto");
  // Other explicit panel policies do not use the browser launch default.
  // auto resolves per client when a browser panel is opened.
  if (values["browser-launch"] === "host" && !["auto", "browser"].includes(policy))
    throw new Failure("BROWSER_LAUNCH_REQUIRES_BROWSER");
  const sessions = new Sessions(
    store,
    policy,
    values["native-binary"] ?? process.env.CROSSDESK_NATIVE_BINARY,
    parse(videoOptions, {
      decode_path: values["video-path"] ?? config.video.decode_path,
      decoder: values["video-decoder"] ?? config.video.decoder,
    }),
    undefined,
  );
  const browser = new BrowserPanel(sessions, launch);
  const terminal = new TerminalPanel(sessions);
  const accountUrl = (await store.accountApiUrl()) || process.env.CROSSDESK_ACCOUNT_API_URL || "";
  const account = accountUrl ? new AccountClient(store, accountUrl) : undefined;
  if (account) await account.restore().catch((error) => {
    if ((error as { retryable?: boolean }).retryable || !account.hasStoredSession) return;
    throw error;
  });
  if (account) {
    sessions.setSignalLoginCredentials(() => account.signalLoginCredentials());
    sessions.setOwnsAccountHostDevice((deviceId) => account.ownsHostDevice(deviceId));
  }
  const accountRevocationPoll = account ? setInterval(() => {
    void account.pollRevocations().then((revoked) => revoked ? sessions.revokeAllSessions() : undefined)
      .catch(() => { /* Temporary account-service failures preserve credentials and sessions. */ });
  }, 10000) : undefined;
  accountRevocationPoll?.unref();
  const handle = serveStdio(() => createServer(sessions, browser, terminal, account), {
    transport: new StdioServerTransport(),
    onerror: () => process.stderr.write("crossdesk-mcp: protocol error\n"),
  });
  let closing = false;
  const close = async () => {
    if (closing) return;
    closing = true;
    if (accountRevocationPoll) clearInterval(accountRevocationPoll);
    await terminal.close();
    await browser.close();
    await sessions.close();
    await handle.close();
  };
  process.stdin.once("end", () => {
    void close();
  });
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const)
    process.once(signal, () => {
      void close().finally(() => {
        process.exitCode = 0;
      });
    });
  process.once("uncaughtException", () => {
    process.stderr.write("crossdesk-mcp: INTERNAL_ERROR\n");
    void close().finally(() => {
      process.exitCode = 1;
    });
  });
}
main().catch((error) => {
  const result = failure(error);
  process.stderr.write(`crossdesk-mcp: ${result.code}${result.reason ? ` (${result.reason})` : ""}\n`);
  process.exitCode = 1;
});
