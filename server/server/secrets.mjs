import { readFileSync } from 'node:fs';

export function readSecretValue(env, name) {
  const directValue = env[name];
  const filePath = env[`${name}_FILE`];
  if (typeof directValue === 'string' && typeof filePath === 'string') {
    throw new Error(`Configure only one of ${name} and ${name}_FILE`);
  }
  if (typeof filePath === 'string' && filePath.trim()) {
    let value;
    try {
      value = readFileSync(filePath, 'utf8').replace(/[\r\n]+$/, '');
    } catch {
      throw new Error(`Unable to read configured ${name}_FILE`);
    }
    if (!value) throw new Error(`Configured ${name}_FILE is empty`);
    return value;
  }
  return typeof directValue === 'string' ? directValue : '';
}
