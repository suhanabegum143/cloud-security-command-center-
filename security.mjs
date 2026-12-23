import { randomBytes, createHmac, scrypt as scryptCb, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(scryptCb);
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0, value = 0, out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits -= 5)) & 31]; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(value) {
  let bits = 0, total = 0;
  const bytes = [];
  for (const ch of value.toUpperCase().replace(/[\s=-]/g,'')) {
    const n = ALPHABET.indexOf(ch);
    if (n < 0) throw new Error('Invalid Base32 secret');
    total = (total << 5) | n;
    bits += 5;
    if (bits >= 8) bytes.push((total >>> (bits -= 8)) & 255);
  }
  return Buffer.from(bytes);
}
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('hex');
export const sha256 = (value) => createHash('sha256').update(value).digest('hex');
export const makeTotpSecret = () => base32Encode(randomBytes(20));
export function totpCode(secret, counter = Math.floor(Date.now() / 30000)) {
  const input = Buffer.alloc(8);
  input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', base32Decode(secret)).update(input).digest();
  const offset = digest[digest.length - 1] & 15;
  const val = (digest.readUInt32BE(offset) & 0x7fffffff) % 1000000;
  return String(val).padStart(6, '0');
}
export function checkTotp(secret, code, lastCounter = -1, now = Date.now()) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const slot = Math.floor(now / 30000);
  for (const drift of [-1, 0, 1]) {
    const counter = slot + drift;
    if (counter <= lastCounter) continue;
    const expected = Buffer.from(totpCode(secret, counter));
    if (timingSafeEqual(Buffer.from(code), expected)) return counter;
  }
  return null;
}
export async function passwordHash(password) {
  const salt = randomBytes(16);
  const hash = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$${salt.toString('hex')}$${hash.toString('hex')}`;
}
export async function passwordVerify(password, stored) {
  const [method, cost, salt, expected] = String(stored).split('$');
  if (method !== 'scrypt' || cost !== '16384' || !/^[a-f\d]{32}$/.test(salt ?? '') || !/^[a-f\d]{128}$/.test(expected ?? '')) return false;
  const computed = await scrypt(password, Buffer.from(salt, 'hex'), 64, { N: 16384, r: 8, p: 1 });
  return timingSafeEqual(computed, Buffer.from(expected,'hex'));
}
const common = ['password','password123','admin123','qwerty','letmein','welcome','1234567890','iloveyou','cloudsecurity'];
export function passwordPolicy(password, email='') {
  if (typeof password !== 'string' || password.length < 12 || password.length > 128 || Buffer.byteLength(password, 'utf8') > 512) return 'Use a password of 12–128 characters.';
  const low = password.toLowerCase();
  if (common.some(x => low.includes(x)) || /^(.)\1{11,}$/.test(password) || /(?:123456|abcdef|qwerty|111111)/i.test(password)) return 'Avoid common passwords, sequences, and repeated characters.';
  if (email && low.includes(email.split('@')[0].toLowerCase()) && email.split('@')[0].length > 3) return 'Do not include your email username in your password.';
  const classes = [/[a-z]/,/[A-Z]/,/\d/,/[^a-z\d]/i].filter(re => re.test(password)).length;
  if (password.length < 16 && classes < 3) return 'Use at least 3 character types or a passphrase of 16+ characters.';
  return null;
}
export function recoveryCodes() {
  return Array.from({length:8}, () => {
    const raw = randomBytes(6).toString('hex').toUpperCase();
    return `${raw.slice(0,6)}-${raw.slice(6)}`;
  });
}
export function normalizeRecovery(value) { return String(value ?? '').replace(/[^0-9a-f]/gi,'').toUpperCase(); }
