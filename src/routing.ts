import {bundledGeoCatalog, type GeoCatalog} from './geodata';
import { HttpError } from './security';
import { object } from './config';

const kinds = ['domains', 'ips', 'geosite', 'geoip'] as const;
const sniffingProtocols = ['http', 'tls', 'quic'];
export type RoutingRules = Record<typeof kinds[number], string[]>;
export type RoutingMode = 'exclude' | 'selective';
export function readMode(value:unknown):RoutingMode {
  if(value==='exclude'||value==='selective')return value;
  throw new HttpError(400,'invalid_route_mode');
}

export function catalog(geoData:GeoCatalog=bundledGeoCatalog) {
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

function category(value: string, type: 'geosite'|'geoip', geoData:GeoCatalog) {
  const lower = value.toLowerCase();
  const code = lower.startsWith(type + ':') ? lower.slice(type.length + 1) : lower;
  if (!geoData[type].categories.includes(code)) throw new HttpError(400, 'unknown_geodata_category');
  return code;
}

export function readRules(value: Record<string, unknown>, geoData:GeoCatalog=bundledGeoCatalog, mode:RoutingMode='exclude'): RoutingRules {
  readMode(mode);
  const rules = {
    domains: readList(value.domains, domain),
    ips: readList(value.ips, ip),
    geosite: readList(value.geosite, line => category(line, 'geosite', geoData)),
    geoip: readList(value.geoip, line => category(line, 'geoip', geoData)),
  };
  if (kinds.every(kind => !rules[kind].length)) throw new HttpError(400, 'empty_route_set');
  // JSON subscriptions must advertise every consumed category in an HTTP
  // header. Explicit sites/IPs are already in the JSON body. Reject a set
  // whose required metadata cannot be delivered by the gateway.
  // Reserve the worst-case pinned upstream URL lengths and activation
  // timestamp so a subsequent immutable mirror/rollback cannot overflow a
  // route set already accepted by this validator.
  happJsonRoutingHeader(rules,mode,{...bundledGeoCatalog,activated_at:4102444800000});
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

export function compileRouting(profile: Record<string, unknown>, rules: RoutingRules, fallbackInbound?: FallbackInbound, mode:RoutingMode='exclude') {
  readMode(mode);
  const selective=mode==='selective';
  const vless = object((profile.outbounds as unknown[])[0]);
  const proxyTag = typeof vless.tag === 'string' && vless.tag ? vless.tag : 'xrpanel-proxy';
  const directTag = proxyTag === 'xrpanel-direct' ? 'xrpanel-direct-1' : 'xrpanel-direct';
  const { domains, ips } = routingTargets(rules);
  const matchTag=selective?proxyTag:directTag;
  const defaultTag=selective?directTag:proxyTag;
  const routing = {
    domainStrategy: 'IPIfNonMatch',
    rules: [
      ...(domains.length ? [{ type: 'field', domain: domains, outboundTag: matchTag }] : []),
      ...(ips.length ? [{ type: 'field', ip: ips, outboundTag: matchTag }] : []),
    ],
  };
  const proxy={...vless,tag:proxyTag},direct={protocol:'freedom',tag:directTag};
  // The default outbound is first, not an unconditional last rule: the latter
  // prevents IPIfNonMatch's second (DNS/IP) pass for domain destinations.
  return {
    proxyTag, directTag, defaultTag, matchTag, routing, inbounds: sniffingInbounds(profile, fallbackInbound, domains.length > 0),
    outbounds: selective?[direct,proxy]:[proxy,direct],
  };
}

export function happJsonRoutingHeader(rules: RoutingRules, mode:RoutingMode='exclude', geoData:GeoCatalog=bundledGeoCatalog) {
  readMode(mode);
  const usesGeo=Boolean(rules.geosite.length||rules.geoip.length);
  const domains=rules.geosite.map(code=>'geosite:'+code),ips=rules.geoip.map(code=>'geoip:'+code);
  const selective=mode==='selective';
  const metadata = {
    Name: 'xrpanel GeoData',
    GlobalProxy: selective?'false':'true',
    ...(usesGeo?{Geoipurl:geoData.geoip.url,Geositeurl:geoData.geosite.url}:{}),
    ...(usesGeo&&geoData.activated_at!==undefined?{LastUpdated:String(Math.floor(geoData.activated_at/1000))}:{}),
    DirectSites: selective?[]:domains,
    DirectIp: selective?[]:ips,
    ProxySites: selective?domains:[],
    ProxyIp: selective?ips:[],
    BlockSites:[],BlockIp:[],
    DomainStrategy:'IPIfNonMatch',
  };
  const header='happ://routing/onadd/' + btoa(JSON.stringify(metadata));
  if(header.length>7500)throw new HttpError(400,'geodata_metadata_too_large');
  return header;
}

// OneXray needs the provider header only for GeoData; Happ JSON uses the
// compact header even without GeoData to replace its prior provider profile.
// The JSON body, not this metadata, defines routing for these subscriptions.
export function geoHeader(rules:RoutingRules,mode:RoutingMode='exclude',geoData:GeoCatalog=bundledGeoCatalog){
  if(!rules.geosite.length&&!rules.geoip.length)return undefined;
  return happJsonRoutingHeader(rules,mode,geoData);
}
