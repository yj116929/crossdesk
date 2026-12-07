import { createHmac, randomBytes, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import nodemailer from 'nodemailer';
import { accountError, normalizeEmail, randomId } from './account-store.mjs';

const challengeLifetime = 5 * 60_000;

export function smtpTransport(configPath, createTransport = nodemailer.createTransport) {
  const config = readSmtpConfig(configPath);
  const address = normalizeEmail(config.user);
  const transport = createTransport({
    host: config.host,
    port: config.port,
    secure: true,
    auth: { user: address, pass: config.password },
    disableFileAccess: true,
    disableUrlAccess: true,
    connectionTimeout: 6500,
    greetingTimeout: 6500,
    socketTimeout: 10000,
  });
  return {
    verify: () => transport.verify(),
    async send(addressTo, code, purpose) {
      const action = purpose === 'register' ? '注册' : purpose === 'password-reset' ? '找回密码' : '登录';
      const result = await transport.sendMail({
        from: { name: 'CrossDesk', address },
        to: addressTo,
        subject: 'CrossDesk 邮箱验证码',
        text: `你正在${action} CrossDesk。验证码为 ${code}，5 分钟内有效。`,
      });
      if (!result.accepted?.some(item => normalizeEmail(item) === addressTo)) {
        throw new Error('SMTP did not accept the recipient');
      }
    },
  };
}

export function readSmtpConfig(configPath) {
  let config;
  try {
    config = JSON.parse(readFileSync(configPath, 'utf8'));
  } catch {
    throw new Error('SMTP secret file is unreadable or invalid JSON');
  }
  if (!config || typeof config !== 'object' || Array.isArray(config) ||
      typeof config.user !== 'string') {
    throw new Error('SMTP secret must include a 163 mailbox account');
  }
  const address = normalizeEmail(config.user);
  if (typeof config.host !== 'string' || config.host.toLowerCase() !== 'smtp.163.com' || config.port !== 465 ||
      !address.endsWith('@163.com') || typeof config.password !== 'string' || !config.password ||
      (config.from !== undefined && normalizeEmail(config.from) !== address)) {
    throw new Error('SMTP secret must configure smtp.163.com on TLS port 465 with the matching 163 mailbox as sender');
  }
  return { host: config.host, port: config.port, user: address, password: config.password };
}

export function setupEmailChallenges(env, store, sendEmail) {
  if (!sendEmail && env.CROSSDESK_SMTP_CONFIG) {
    sendEmail = smtpTransport(env.CROSSDESK_SMTP_CONFIG).send;
  }
  if (sendEmail && (typeof env.CROSSDESK_CHALLENGE_PEPPER !== 'string' ||
      env.CROSSDESK_CHALLENGE_PEPPER.length < 32)) {
    throw new Error('CROSSDESK_CHALLENGE_PEPPER must contain at least 32 characters when email is enabled');
  }
  const pepper = env.CROSSDESK_CHALLENGE_PEPPER || randomBytes(32).toString('base64url');

  const proof = (challengeId, code) => createHmac('sha256', pepper)
    .update(`${challengeId}:${code}`).digest('base64url');

  async function issue(emailValue, purpose, sourceIp = '') {
    if (!sendEmail) throw accountError(503, 'email_not_configured', '邮箱服务尚未配置');
    const email = normalizeEmail(emailValue);
    const now = Date.now();
    if (!['register', 'password-reset'].includes(purpose)) {
      throw accountError(400, 'invalid_challenge_purpose', '验证码用途无效');
    }
    let resetAccount = null;
    if (purpose === 'register') {
      if (!store.isRegistrationAllowed(email)) {
        throw accountError(403, 'registration_not_allowed', '此邮箱未获得注册授权');
      }
    }
    if (purpose === 'password-reset') resetAccount = store.findAccountByEmail(email);
    const sendEventId = store.reserveEmailSend(email, sourceIp, purpose, now);
    if (purpose === 'password-reset' && !resetAccount) {
      store.finishEmailSend(sendEventId, 'suppressed');
      return { challengeId: randomId(32), expiresAt: now + challengeLifetime };
    }
    const challengeId = randomId(32);
    const code = String(randomInt(1_000_000)).padStart(6, '0');
    try {
      store.createAuthChallenge({
        challengeId,
        email,
        purpose,
        proofHash: proof(challengeId, code),
        expiresAt: now + challengeLifetime,
        now,
      });
    } catch (error) {
      store.finishEmailSend(sendEventId, 'failed');
      throw error;
    }
    if (purpose === 'password-reset') {
      Promise.resolve().then(() => sendEmail(email, code, purpose))
        .then(() => {
          store.activateAuthChallenge(challengeId);
          store.finishEmailSend(sendEventId, 'delivered');
        })
        .catch(() => {
          store.deleteAuthChallenge(challengeId);
          store.finishEmailSend(sendEventId, 'failed');
        });
      return { challengeId, expiresAt: now + challengeLifetime };
    }
    try {
      await sendEmail(email, code, purpose);
      store.activateAuthChallenge(challengeId);
      store.finishEmailSend(sendEventId, 'delivered');
    } catch {
      store.deleteAuthChallenge(challengeId);
      store.finishEmailSend(sendEventId, 'failed');
      throw accountError(502, 'email_delivery_failed', '验证码邮件发送失败，请稍后重试');
    }
    return { challengeId, expiresAt: now + challengeLifetime };
  }

  function verify(challengeId, purpose, code) {
    if (typeof challengeId !== 'string' || !/^[\w-]{43}$/.test(challengeId) ||
        typeof code !== 'string' || !/^\d{6}$/.test(code)) {
      throw accountError(401, 'challenge_invalid', '验证码无效或已过期');
    }
    const result = store.verifyAuthChallenge(challengeId, purpose, proof(challengeId, code));
    if (!result.valid) throw accountError(401, 'challenge_invalid', '验证码无效或已过期');
    return result.email;
  }

  return { enabled: Boolean(sendEmail), issue, verify };
}
