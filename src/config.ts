import { HttpError } from './security';

export const uuidPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
type JsonObject = Record<string, unknown>;
const marker = '{{UUID}}';
const transports = new Set(['tcp', 'raw']);
const forbiddenKeys = new Set([
  'privatekey', 'passwords', 'clients', 'accounts', 'certificates',
  'certificatefile', 'keyfile', 'sslkeylog', 'log', 'api',
  'stats', 'metrics', 'reverse', 'observatory', 'burstobservatory',
]);

export function object(value: unknown): JsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new HttpError(400, 'invalid_template');
  }
  return value as JsonObject;
}

function checkValues(value: unknown, depth = 0) {
  if (depth > 20) throw new HttpError(400, 'invalid_template');
  if (Array.isArray(value)) {
    for (const entry of value) checkValues(entry, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) {
      const lower = key.toLowerCase();
      if (forbiddenKeys.has(lower) || ['__proto__', 'constructor', 'prototype'].includes(lower)) {
        throw new HttpError(400, 'invalid_template');
      }
      checkValues(entry, depth + 1);
    }
  }
}

function inspectProfile(profile: JsonObject, transport: string) {
  checkValues(profile);
  if (!Array.isArray(profile.outbounds) || profile.outbounds.length !== 1) {
    throw new HttpError(400, 'invalid_template');
  }
  const outbound = object(profile.outbounds[0]);
  const stream = object(outbound.streamSettings);
  const settings = object(outbound.settings);
  if (outbound.protocol !== 'vless') throw new HttpError(400, 'invalid_template');
  const reality = transport === 'reality';
  if (reality ? stream.security !== 'reality' || !transports.has(String(stream.network))
    : stream.security !== 'tls' || stream.network !== 'xhttp') throw new HttpError(400, 'invalid_transport');

  if ('dialerProxy' in object(stream.sockopt ?? {}) || 'proxySettings' in outbound) {
    throw new HttpError(400, 'invalid_template');
  }
  const security = object(reality ? stream.realitySettings : stream.tlsSettings);
  if (security.allowInsecure === true || typeof security.serverName !== 'string' || !security.serverName) {
    throw new HttpError(400, 'invalid_template');
  }
  if (reality) {
    // Current Xray calls the client-side public key "password". Older clients also use "publicKey".
    if (typeof (security.password ?? security.publicKey) !== 'string' || !(security.password ?? security.publicKey)) {
      throw new HttpError(400, 'invalid_template');
    }
  }

  let user: JsonObject;
  if (Array.isArray(settings.vnext)) {
    if (settings.vnext.length !== 1 || 'address' in settings || 'id' in settings) {
      throw new HttpError(400, 'invalid_template');
    }
    const endpoint = object(settings.vnext[0]);
    validateAddress(endpoint);
    if (!Array.isArray(endpoint.users) || endpoint.users.length !== 1) throw new HttpError(400, 'invalid_template');
    user = object(endpoint.users[0]);
  } else {
    validateAddress(settings);
    user = settings;
  }
  if (user.id !== marker || user.encryption !== 'none' || 'email' in user) {
    throw new HttpError(400, 'invalid_template');
  }
  const flow = user.flow ?? '';
  if (flow !== '' && (flow !== 'xtls-rprx-vision' || !reality)) throw new HttpError(400, 'invalid_template');

  if ('inbounds' in profile) {
    if (!Array.isArray(profile.inbounds) || profile.inbounds.length > 2) throw new HttpError(400, 'invalid_template');
    for (const value of profile.inbounds) {
      const inbound = object(value);
      if (!['socks', 'http'].includes(String(inbound.protocol)) || inbound.listen !== '127.0.0.1') {
        throw new HttpError(400, 'invalid_template');
      }
    }
  }
  const document = JSON.stringify(profile);
  if (document.length > 16384 || document.split(marker).length !== 2) {
    throw new HttpError(400, 'invalid_template');
  }
  return { document, flow };
}

function validateAddress(endpoint: JsonObject) {
  if (typeof endpoint.address !== 'string' || !endpoint.address || /[\s/?#@]/.test(endpoint.address)
    || !Number.isInteger(endpoint.port) || Number(endpoint.port) < 1 || Number(endpoint.port) > 65535) {
    throw new HttpError(400, 'invalid_template');
  }
}

export function templates(onexray: unknown, happ: unknown, transport: string) {
  const one = inspectProfile(object(onexray), transport);
  const other = inspectProfile(object(happ), transport);
  if (one.flow !== other.flow) throw new HttpError(400, 'mismatched_flow');
  return { one: one.document, happ: other.document, flow: one.flow };
}

export function render(template: string, credential: string, label: string) {
  if (!uuidPattern.test(credential)) throw new Error('Invalid stored credential');
  const profile = JSON.parse(template.replace(marker, credential)) as JsonObject;
  profile.remarks = 'xrpanel | ' + label;
  return profile;
}

// Xray 26.12.22 removed the legacy VLESS settings.vnext format. All accepted
// xrpanel templates have one outbound, one endpoint and one user. Normalize
// only the disposable JSON response: keep the original templates and UUIDs in
// D1 and keep the native-link representability check on those original shapes.
export function flatVlessProfile(profile: JsonObject): JsonObject {
  const outbound = object((profile.outbounds as unknown[])[0]);
  const settings = object(outbound.settings);
  if (!Array.isArray(settings.vnext)) {
    if (!Object.hasOwn(settings, 'vnext')) return profile;
    // A flat template may previously have used an explicitly null legacy field.
    const { vnext, ...flat } = settings;
    return { ...profile, outbounds: [{ ...outbound, settings: flat }] };
  }
  const endpoint = object(settings.vnext[0]);
  const user = object((endpoint.users as unknown[])[0]);
  const { vnext, ...extensions } = settings;
  // The old nested core read the effective endpoint and user only from vnext,
  // not from duplicate account fields at settings level. Keep settings-level
  // extensions, and copy the effective account without resurrecting ignored
  // defaults. Do not promote unknown endpoint fields into account settings.
  for (const key of ['address', 'port', 'id', 'encryption', 'flow', 'level', 'email',
    'seed', 'reverse', 'testpre', 'testseed']) delete extensions[key];
  const { address: ignoredAddress, port: ignoredPort, vnext: ignoredVnext,
    users: ignoredUsers, multiplex: ignoredMultiplex, ...account } = user;
  const flat = { ...account, ...extensions, address: endpoint.address, port: endpoint.port };
  return { ...profile, outbounds: [{ ...outbound, settings: flat }] };
}

export function vlessUrl(template: string, credential: string, label: string) {
  if (!uuidPattern.test(credential)) throw new Error('Invalid stored credential');
  const outbound = JSON.parse(template).outbounds[0];
  const nested = outbound.settings.vnext?.[0];
  const endpoint = nested ?? outbound.settings;
  const user = nested ? nested.users[0] : outbound.settings;
  const { address, port } = endpoint;
  const host = address.includes(':') && !address.startsWith('[') ? '[' + address + ']' : address;
  const server = URL.parse('https://' + host);
  if (!server || server.pathname !== '/' || address.includes('\\')) return null;
  const stream = outbound.streamSettings;
  const xhttp = stream.network === 'xhttp';
  const security = xhttp ? stream.tlsSettings : stream.realitySettings;
  const query = new URLSearchParams({
    encryption: user.encryption,
    type: xhttp ? 'xhttp' : 'tcp',
    security: stream.security,
    sni: security.serverName,
  });
  const add = (name: string, value: unknown) => {
    if (typeof value === 'string' && value) query.set(name, value);
  };
  add('flow', user.flow);
  add('fp', security.fingerprint);
  if (xhttp) {
    const settings = stream.xhttpSettings;
    add('alpn', Array.isArray(security.alpn) ? security.alpn.join(',') : undefined);
    add('host', settings?.host);
    add('path', settings?.path);
    add('mode', settings?.mode);
    add('extra', JSON.stringify(settings?.extra));
  } else {
    add('pbk', security.password ?? security.publicKey);
    add('sid', security.shortId);
    add('spx', security.spiderX);
  }

  return `vless://${credential}@${server.hostname}:${port}?${query.toString().replaceAll('+', '%20')}#${encodeURIComponent('xrpanel | ' + label)}`;
}
