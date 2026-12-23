import geoData from './geodata.json';
import { HttpError } from './security';
import { object } from './config';

const kinds = ['domains', 'ips', 'geosite', 'geoip'] as const;
const sniffingProtocols = ['http', 'tls', 'quic'];
export type RoutingRules = Record<typeof kinds[number], string[]>;
const categorySets = {
  geosite: new Set(geoData.geosite.categories),
  geoip: new Set(geoData.geoip.categories),
};

export function catalog() {
  return {
    version: geoData.version,
    geosite: geoData.geosite.categories,
    geoip: geoData.geoip.categories,
  };
}

function domain(value: string) {
  if (/[\s:/?#@%\\[\]]|[\u0000-\u001f]/u.test(value)) throw new HttpError(400, 'invalid_route_domain');
  try {
    const host = new URL('http://' + value).hostname.toLowerCase().replace(/\.$/, '');
    if (host.length <= 253 && host.includes('.') && !/^\d+(?:\.\d+){3}$/.test(host)
        && host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      return host;
    }
  } catch {
    // Invalid IDNA input is reported as a validation error.
  }
  throw new HttpError(400, 'invalid_route_domain');
}

function ipv4(value: string) {
  const octets = value.split('.');
  return octets.length === 4 && octets.every(octet => /^(0|[1-9]\d{0,2})$/.test(octet) && +octet <= 255);
}

function ip(value: string) {
  const [address, prefix, extra] = value.split('/');
  const v6 = address.includes(':');
  if (extra !== undefined || (prefix !== undefined && (!/^(0|[1-9]\d{0,2})$/.test(prefix) || +prefix > (v6 ? 128 : 32)))) {
    throw new HttpError(400, 'invalid_route_ip');
  }
  if (v6 && /^[0-9a-f:.]+$/i.test(address)) {
    try {
      const normalized = new URL('http://[' + address + ']').hostname.slice(1, -1);
      return normalized + (prefix === undefined ? '' : '/' + prefix);
    } catch {
      throw new HttpError(400, 'invalid_route_ip');
    }
  }
  if (!v6 && ipv4(address)) return address + (prefix === undefined ? '' : '/' + prefix);
  throw new HttpError(400, 'invalid_route_ip');
}

function readList(value: unknown, normalize: (line: string) => string) {
  if (!Array.isArray(value) || value.length > 2000) throw new HttpError(400, 'invalid_route_list');
  const unique = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== 'string' || entry.length > 320) throw new HttpError(400, 'invalid_route_list');
    const line = entry.trim();
    if (line) unique.add(normalize(line));
  }
  return [...unique];
}

function category(value: string, type: keyof typeof categorySets) {
  const lower = value.toLowerCase();
  const code = lower.startsWith(type + ':') ? lower.slice(type.length + 1) : lower;
  if (!categorySets[type].has(code)) throw new HttpError(400, 'unknown_geodata_category');
  return code;
}

export function readRules(value: Record<string, unknown>): RoutingRules {
  const rules = {
    domains: readList(value.domains, domain),
    ips: readList(value.ips, ip),
    geosite: readList(value.geosite, line => category(line, 'geosite')),
    geoip: readList(value.geoip, line => category(line, 'geoip')),
  };
  if (kinds.every(kind => !rules[kind].length)) throw new HttpError(400, 'empty_route_set');
  return rules;
}

export function canRoute(template: string) {
  const { routing } = JSON.parse(template);
  return routing === undefined || (routing !== null && typeof routing === 'object' && !Array.isArray(routing)
    && Object.keys(routing).every(key => key === 'rules' || key === 'domainStrategy')
    && (routing.rules === undefined || (Array.isArray(routing.rules) && routing.rules.length === 0)));
}

type FallbackInbound = 'tun' | 'socks';

function sniffingInbounds(
  profile: Record<string, unknown>, fallback: FallbackInbound | undefined, hasDomains: boolean,
): Record<string, unknown>[] | undefined {
  const inbounds = profile.inbounds as Record<string, unknown>[] | undefined;
  if (!hasDomains) return inbounds;
  if (!inbounds?.length) {
    if (!fallback) return inbounds;
    const sniffing = { enabled: true, routeOnly: true, destOverride: [...sniffingProtocols, 'fakedns'] };
    if (fallback === 'tun') return [{ protocol: 'tun', tag: 'tunIn', settings: {}, sniffing }];
    return [{ protocol: 'socks', tag: 'mixed', listen: '127.0.0.1', port: 10808, settings: { udp: true }, sniffing }];
  }
  return inbounds.map(inbound => {
    const sniffing = (inbound.sniffing ?? {}) as Record<string, unknown>;
    const configured = Array.isArray(sniffing.destOverride) ? sniffing.destOverride : [];
    return { ...inbound, sniffing: { ...sniffing, enabled: true, metadataOnly: false, routeOnly: true,
      destOverride: [...new Set([...configured, ...sniffingProtocols])] } };
  });
}

export function routingTargets(rules: RoutingRules) {
  return {
    domains: [...rules.domains.map(value => 'domain:' + value), ...rules.geosite.map(value => 'geosite:' + value)],
    ips: [...rules.ips, ...rules.geoip.map(value => 'geoip:' + value)],
  };
}

export function compileRouting(profile: Record<string, unknown>, rules: RoutingRules, fallbackInbound?: FallbackInbound) {
  const vless = object((profile.outbounds as unknown[])[0]);
  const proxyTag = typeof vless.tag === 'string' && vless.tag ? vless.tag : 'xrpanel-proxy';
  const directTag = proxyTag === 'xrpanel-direct' ? 'xrpanel-direct-1' : 'xrpanel-direct';
  const { domains, ips } = routingTargets(rules);
  const routing = {
    domainStrategy: 'IPIfNonMatch',
    rules: [
      ...(domains.length ? [{ type: 'field', domain: domains, outboundTag: directTag }] : []),
      ...(ips.length ? [{ type: 'field', ip: ips, outboundTag: directTag }] : []),
    ],
  };
  return {
    proxyTag, directTag, routing, inbounds: sniffingInbounds(profile, fallbackInbound, domains.length > 0),
    outbounds: [{ ...vless, tag: proxyTag }, { protocol: 'freedom', tag: directTag }],
  };
}

export function geoHeader(rules: RoutingRules) {
  if (!rules.geosite.length && !rules.geoip.length) return undefined;
  const metadata = {
    Name: 'xrpanel GeoData',
    GlobalProxy: 'true',
    Geoipurl: geoData.geoip.url,
    Geositeurl: geoData.geosite.url,
    DirectSites: [],
    DirectIp: [],
  };
  return 'happ://routing/onadd/' + btoa(JSON.stringify(metadata));
}
