import argon2 from 'argon2';
import { randomBytes } from 'node:crypto';
import { accountError } from './account-store.mjs';

const parameters = {
  type: argon2.argon2id,
  version: 0x13,
  memoryCost: 19 * 1024,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};
let dummyPasswordHash;

export function validatePassword(value) {
  if (typeof value !== 'string' || value.length < 10 || Buffer.byteLength(value) > 240) {
    throw accountError(400, 'invalid_password', '密码至少 10 个字符，最多 240 字节');
  }
  return value;
}

export async function hashPassword(value) {
  return argon2.hash(validatePassword(value), parameters);
}

async function dummyHash() {
  if (!dummyPasswordHash) {
    dummyPasswordHash = argon2.hash(randomBytes(32), parameters);
  }
  return dummyPasswordHash;
}

export async function verifyPassword(value, encoded) {
  const password = typeof value === 'string' ? value : '';
  const candidate = typeof encoded === 'string' && encoded.startsWith('$argon2id$')
    ? encoded : await dummyHash();
  try {
    const matches = await argon2.verify(candidate, password);
    return typeof encoded === 'string' && encoded.startsWith('$argon2id$') && matches;
  } catch {
    await argon2.verify(await dummyHash(), password).catch(() => false);
    return false;
  }
}
