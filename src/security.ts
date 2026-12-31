import { createRemoteJWKSet, jwtVerify } from 'jose';

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  ADMIN_HOST: string;
  PUBLIC_HOST: string;
  ACCESS_ISSUER: string;
  ACCESS_AUDIENCE: string;
  ADMIN_EMAILS: string;
  DATA_KEY_V1: string;
  LOCAL_ADMIN_PASSWORD?: string;
  AGENT_INSTALLER_SHA256?: string;
  AGENT_RELEASE_VERSION?: string;
  TRAFFIC_DAILY_WRITE_BUDGET?: string;
  HAPP_PROFILE_TITLE?: string;
  HAPP_UPDATE_INTERVAL_HOURS?: string;
  HAPP_SUPPORT_URL?: string;
  HAPP_PROFILE_WEB_PAGE_URL?: string;
  HAPP_ANNOUNCE?: string;
}

export class HttpError extends Error {
  constructor(public status: number, public code: string) { super(code); }
}

const utf8 = new TextEncoder();
const decode = new TextDecoder('utf-8', { fatal: true });
const jwksByIssuer = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
const loopback = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function localMode(url: URL, env: Env) {
  return loopback.has(url.hostname) && Boolean(env.LOCAL_ADMIN_PASSWORD);
}

export async function administrator(request: Request, url: URL, env: Env) {
  if (localMode(url, env)) {
    const expected = 'Basic ' + btoa('admin:' + env.LOCAL_ADMIN_PASSWORD);
    const supplied = request.headers.get('Authorization') ?? '';
    if (await hash(expected) !== await hash(supplied)) throw new HttpError(401, 'login_required');
    return 'local-admin';
  }

  const issuer = env.ACCESS_ISSUER;
  const assertion = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!assertion || !env.ACCESS_AUDIENCE || !/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)) {
    throw new HttpError(401, 'login_required');
  }
  let keys = jwksByIssuer.get(issuer);
  if (!keys) {
    keys = createRemoteJWKSet(new URL('/cdn-cgi/access/certs', issuer));
    jwksByIssuer.set(issuer, keys);
  }
  try {
    const { payload } = await jwtVerify(assertion, keys, {
      issuer,
      audience: env.ACCESS_AUDIENCE,
      algorithms: ['RS256'],
      requiredClaims: ['exp', 'email'],
    });
    const allowed = env.ADMIN_EMAILS.split(',').map(email => email.trim().toLowerCase());
    if (typeof payload.email === 'string' && payload.email && allowed.includes(payload.email.toLowerCase())) {
      return payload.email;
    }
  } catch {
    throw new HttpError(401, 'login_required');
  }
  throw new HttpError(403, 'admin_forbidden');
}

function b64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function from64(value: string) {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
}

export function secret() {
  return b64(crypto.getRandomValues(new Uint8Array(32)));
}

export async function hash(value: string) {
  return b64(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(value))));
}

async function dataKey(env: Env) {
  const raw = from64(env.DATA_KEY_V1);
  if (raw.length !== 32) throw new Error('Invalid data key');
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function seal(env: Env, context: string, value: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const result = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8.encode(context) }, await dataKey(env), utf8.encode(value),
  );
  return ['v1', b64(iv), b64(new Uint8Array(result))].join('.');
}

export async function unseal(env: Env, context: string, value: string) {
  const [version, nonce, cipher] = value.split('.');
  if (version !== 'v1') throw new Error('Unknown key version');
  const result = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: from64(nonce), additionalData: utf8.encode(context) }, await dataKey(env), from64(cipher),
  );
  return decode.decode(result);
}

export async function readObject(request: Request): Promise<Record<string, unknown>> {
  if (request.headers.get('Content-Type')?.split(';')[0].trim() !== 'application/json') {
    throw new HttpError(415, 'json_required');
  }
  const reader = request.body?.getReader();
  if (!reader) throw new HttpError(400, 'invalid_json');
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 128 * 1024) {
        await reader.cancel();
        throw new HttpError(413, 'body_too_large');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const result: unknown = JSON.parse(decode.decode(bytes));
    if (typeof result === 'object' && result !== null && !Array.isArray(result)) {
      return result as Record<string, unknown>;
    }
  } catch (error) {
    if (error instanceof HttpError) throw error;
  }
  throw new HttpError(400, 'invalid_json');
}
