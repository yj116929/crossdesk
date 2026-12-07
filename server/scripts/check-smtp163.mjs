import { connect } from 'node:tls';
import { readSmtpConfig, smtpTransport } from '../server/email.mjs';

const tlsOnly = process.argv.includes('--tls-only');
const configPath = process.argv.slice(2).find(argument => argument !== '--tls-only') ||
  process.env.CROSSDESK_SMTP_CONFIG;
if (tlsOnly) {
  try {
    await verifyTlsEndpoint('smtp.163.com', 465);
    process.stdout.write('smtp.163.com TLS port 465 connection verified. No credentials or mail were used.\n');
  } catch (error) {
    process.stderr.write(`SMTP configuration check failed: ${error.message}\n`);
    process.exitCode = 1;
  }
} else if (!configPath) {
  process.stderr.write('Provide the mounted SMTP secret file path, or use --tls-only.\n');
  process.exitCode = 2;
} else {
  try {
    readSmtpConfig(configPath);
    await smtpTransport(configPath).verify();
    process.stdout.write('SMTP secret format, 163 sender match, TLS connection, and SMTP authentication verified. No mail was sent.\n');
  } catch {
    process.stderr.write('SMTP configuration check failed. Check the mounted secret, mailbox authorization, sender match, and outbound TLS access. No secret value was logged.\n');
    process.exitCode = 1;
  }
}

function verifyTlsEndpoint(host, port) {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port, servername: host, rejectUnauthorized: true });
    const timeout = setTimeout(() => socket.destroy(new Error('TLS connection timed out')), 6500);
    socket.once('secureConnect', () => {
      clearTimeout(timeout);
      socket.end();
      resolve();
    });
    socket.once('error', error => {
      clearTimeout(timeout);
      reject(new Error('TLS connection to smtp.163.com:465 failed'));
    });
    socket.once('close', () => clearTimeout(timeout));
  });
}
