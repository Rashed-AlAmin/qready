import { generateKeyPairSync } from 'crypto';

export function makeKey(): unknown {
  return generateKeyPairSync('ec', { namedCurve: 'P-256' });
}
