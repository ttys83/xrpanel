import { routingTargets, readMode, type RoutingRules, type RoutingMode } from './routing';
import type { Env } from './security';
import {bundledGeoCatalog, type GeoCatalog} from './geodata';

type JsonObject = Record<string, unknown>;

function record(value: unknown): JsonObject | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : undefined;
}

function only(value: JsonObject, keys: string[]) {
  return Object.keys(value).every(key => keys.includes(key));
}

function optionalStrings(value: JsonObject, keys: string[]) {
  return keys.every(key => value[key] === undefined || typeof value[key] === 'string');
}

function forHeader(value: string) {
  if (/^[\x20-\x7e]*$/.test(value) && !value.startsWith('base64:')) return value;
  let bytes = '';
  for (const byte of new TextEncoder().encode(value)) bytes += String.fromCharCode(byte);
  return 'base64:' + btoa(bytes);
}

function limitedText(value: string | undefined, max: number) {
  if (!value) return '';
  const line = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return [...line].slice(0, max).join('');
}

function httpsUrl(value: string | undefined) {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password) return url.href;
  } catch {
    // Invalid optional metadata should not prevent subscription updates.
  }
  return undefined;
}

export function happHeaders(env: Env, expiresAt: number | null, xrayTun: boolean) {
  const title = limitedText(env.HAPP_PROFILE_TITLE, 25);
  const announce = limitedText(env.HAPP_ANNOUNCE, 200);
  const hours = Number(env.HAPP_UPDATE_INTERVAL_HOURS);
  const headers: Record<string, string> = {
    'profile-title': forHeader(title || 'xrpanel'),
    'profile-update-interval': String(Number.isSafeInteger(hours) && hours >= 1 ? hours : 1),
  };
  if (xrayTun) headers['tun-type'] = 'xray';
  if (expiresAt !== null) headers['subscription-userinfo'] = 'expire=' + Math.floor(expiresAt / 1000);
  if (announce) headers.announce = forHeader(announce);
  const support = httpsUrl(env.HAPP_SUPPORT_URL);
  if (support) headers['support-url'] = support;
  const page = httpsUrl(env.HAPP_PROFILE_WEB_PAGE_URL);
  if (page) headers['profile-web-page-url'] = page;
  return headers;
}

export function happNativeProfile(rules: RoutingRules, mode:RoutingMode='exclude', geoData:GeoCatalog=bundledGeoCatalog) {
  readMode(mode); const selective=mode==='selective';
  const { domains, ips } = routingTargets(rules);
  const useGeoData = rules.geosite.length || rules.geoip.length;
  return {
    Name: 'xrpanel',
    GlobalProxy: selective?'false':'true',
    DomainStrategy: 'IPIfNonMatch',
    ...(useGeoData ? { Geoipurl: geoData.geoip.url, Geositeurl: geoData.geosite.url } : {}),
    ...(useGeoData&&geoData.activated_at!==undefined?{LastUpdated:String(Math.floor(geoData.activated_at/1000))}:{}),
    DirectSites: selective?[]:domains,
    DirectIp: selective?[]:ips,
    ProxySites: selective?domains:[],
    ProxyIp: selective?ips:[],
    BlockSites: [],
    BlockIp: [],
  };
}

export function happNativeRouting(rules: RoutingRules | null, headers: Record<string, string>, mode:RoutingMode='exclude', geoData:GeoCatalog=bundledGeoCatalog) {
  headers['routing-enable'] = rules ? 'true' : '0';
  if (!rules) {
    headers.routing = 'happ://routing/off';
    return '';
  }
  const link = 'happ://routing/onadd/' + btoa(JSON.stringify(happNativeProfile(rules,mode,geoData)));
  // A long profile can also travel on its own line in the plain-text subscription.
  if (link.length > 7500) return link + '\n';
  headers.routing = link;
  return '';
}

function set(params: URLSearchParams, name: string, value: unknown) {
  if (typeof value === 'string' && value) params.set(name, value);
}

function transportParams(stream: JsonObject, params: URLSearchParams) {
  if (stream.security === 'tls' && stream.network === 'xhttp') {
    const tls = record(stream.tlsSettings);
    const xhttp = record(stream.xhttpSettings);
    if (!tls || !xhttp || !only(stream, ['security', 'network', 'tlsSettings', 'xhttpSettings'])
        || !only(tls, ['serverName', 'alpn', 'fingerprint', 'allowInsecure'])
        || !only(xhttp, ['host', 'path', 'mode', 'extra'])) return false;
    if (!optionalStrings(tls, ['serverName', 'fingerprint']) || !optionalStrings(xhttp, ['host', 'path', 'mode'])
        || (tls.alpn !== undefined && (!Array.isArray(tls.alpn) || tls.alpn.some(value => typeof value !== 'string')))
        || (xhttp.extra !== undefined && !record(xhttp.extra))) return false;
    params.set('security', 'tls');
    params.set('type', 'xhttp');
    set(params, 'sni', tls.serverName);
    set(params, 'fp', tls.fingerprint);
    if (Array.isArray(tls.alpn) && tls.alpn.length) params.set('alpn', tls.alpn.join(','));
    for (const key of ['host', 'path', 'mode']) set(params, key, xhttp[key]);
    if (record(xhttp.extra)) params.set('extra', JSON.stringify(xhttp.extra));
    return true;
  }
  if (stream.security !== 'reality' || !['tcp', 'raw'].includes(String(stream.network))
      || !only(stream, ['security', 'network', 'realitySettings', 'tcpSettings', 'rawSettings'])) return false;
  const reality = record(stream.realitySettings);
  if (!reality || !only(reality, ['serverName', 'publicKey', 'password', 'shortId', 'fingerprint', 'spiderX', 'allowInsecure'])) return false;
  if (!optionalStrings(reality, ['serverName', 'publicKey', 'password', 'shortId', 'fingerprint', 'spiderX'])) return false;
  for (const key of ['tcpSettings', 'rawSettings']) {
    if (stream[key] === undefined) continue;
    const raw = record(stream[key]);
    const header = record(raw?.header);
    if (!raw || !only(raw, ['header']) || (raw.header !== undefined
        && (!header || !only(header, ['type']) || (header.type !== undefined && header.type !== 'none')))) {
      return false;
    }
  }
  params.set('security', 'reality');
  params.set('type', 'tcp');
  set(params, 'sni', reality.serverName);
  set(params, 'fp', reality.fingerprint);
  set(params, 'pbk', reality.password ?? reality.publicKey);
  set(params, 'sid', reality.shortId);
  set(params, 'spx', reality.spiderX);
  return true;
}

export function happVlessLink(profile: JsonObject): string | undefined {
  // Native links describe the remote connection. Full JSON remains available for custom policies.
  if (!only(profile, ['outbounds', 'remarks', 'inbounds', 'routing', 'meta'])
      || (profile.meta !== undefined && profile.meta !== null)) return undefined;
  const routing = record(profile.routing);
  if (profile.routing !== undefined && (!routing || !only(routing, ['rules', 'domainStrategy'])
      || (routing.rules !== undefined && (!Array.isArray(routing.rules) || routing.rules.length)))) return undefined;

  const outbound = Array.isArray(profile.outbounds) && profile.outbounds.length === 1 ? record(profile.outbounds[0]) : undefined;
  if (!outbound || outbound.protocol !== 'vless' || !only(outbound, ['tag', 'protocol', 'settings', 'streamSettings'])) return undefined;
  const settings = record(outbound.settings);
  const stream = record(outbound.streamSettings);
  if (!settings || !stream) return undefined;
  const vnext = Array.isArray(settings.vnext);
  const endpoint = vnext ? record((settings.vnext as unknown[])[0]) : settings;
  const user = vnext && Array.isArray(endpoint?.users) ? record(endpoint.users[0]) : endpoint;
  if (!endpoint || !user) return undefined;
  if (vnext ? !only(settings, ['vnext']) || !only(endpoint, ['address', 'port', 'users']) || !only(user, ['id', 'encryption', 'flow'])
    : !only(settings, ['address', 'port', 'id', 'encryption', 'flow'])) return undefined;
  if (typeof endpoint.address !== 'string' || typeof endpoint.port !== 'number' || typeof user.id !== 'string') return undefined;

  let address = endpoint.address.includes(':') && !endpoint.address.startsWith('[')
    ? '[' + endpoint.address + ']' : endpoint.address;
  try {
    address = new URL('http://' + address).hostname;
  } catch {
    return undefined;
  }
  const params = new URLSearchParams({ encryption: 'none' });
  set(params, 'flow', user.flow);
  if (!transportParams(stream, params)) return undefined;
  return 'vless://' + user.id + '@' + address + ':' + endpoint.port + '?' + params.toString().replaceAll('+', '%20')
    + '#' + encodeURIComponent(String(profile.remarks));
}
