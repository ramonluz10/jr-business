import argon2 from 'argon2';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';

export const SESSION_TTL_SECONDS = 8 * 60 * 60;

export function passwordValid(password) {
  return typeof password === 'string' &&
    password.length >= 10 &&
    password.length <= 100 &&
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /\d/.test(password) &&
    /[^A-Za-z0-9]/.test(password);
}

export async function hashPassword(password) {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 3,
    parallelism: 1
  });
}

export async function verifyPassword(password, hash) {
  if (!hash) return false;
  if (hash.startsWith('$argon2')) return argon2.verify(hash, password);
  if (hash.startsWith('$2')) return bcrypt.compare(password, hash);
  return false;
}

export function setSessionCookies(res, token) {
  const secure = process.env.NODE_ENV === 'production';
  res.cookie('jr_session', token, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: SESSION_TTL_SECONDS * 1000,
    path: '/'
  });
  const csrf = crypto.randomBytes(32).toString('base64url');
  res.cookie('jr_csrf', csrf, {
    httpOnly: false,
    secure,
    sameSite: 'lax',
    maxAge: SESSION_TTL_SECONDS * 1000,
    path: '/'
  });
  return csrf;
}

export function clearSessionCookies(res) {
  const secure = process.env.NODE_ENV === 'production';
  res.clearCookie('jr_session', { httpOnly: true, secure, sameSite: 'lax', path: '/' });
  res.clearCookie('jr_csrf', { httpOnly: false, secure, sameSite: 'lax', path: '/' });
}

export function encryptSensitive(value) {
  const key = process.env.INTEGRATION_SECRET_KEY;
  if (!key || key.length < 32) throw new Error('INTEGRATION_SECRET_KEY não configurada.');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', crypto.createHash('sha256').update(key).digest(), iv);
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return JSON.stringify({
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: encrypted.toString('base64')
  });
}

export function decryptSensitive(payload) {
  const key = process.env.INTEGRATION_SECRET_KEY;
  if (!key || key.length < 32) throw new Error('INTEGRATION_SECRET_KEY não configurada.');
  const parsed = JSON.parse(payload);
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    crypto.createHash('sha256').update(key).digest(),
    Buffer.from(parsed.iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(parsed.tag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(parsed.data, 'base64')),
    decipher.final()
  ]).toString('utf8');
}

export function requireCsrf(req, res, next) {
  if (!req.cookies?.jr_session) return next();
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const csrfCookie = req.cookies.jr_csrf;
  const csrfHeader = req.headers['x-csrf-token'];
  if (!csrfCookie || !csrfHeader || csrfCookie !== csrfHeader) {
    return res.status(403).json({ error: 'Validação CSRF inválida.' });
  }
  next();
}
