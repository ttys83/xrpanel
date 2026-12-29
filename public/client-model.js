// Strict, side-effect-free client model shared by the browser and the Worker.
// Raw subscription URLs are deliberately handled in a browser-only module.
export const uuidLike = /[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/i;
const unsafeText = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u;
const fail = (code='invalid_client') => { throw new Error(code); };
export function keys(value, allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !allowed.includes(k))) fail();
  return value;
}
function clean(v,max) {
  if (typeof v !== 'string' || v.length>max || unsafeText.test(v) || uuidLike.test(v) || /vless:\/\//i.test(v)) fail();
  return v;
}
export function hostname(s) {
  clean(s,253);
  if (!s || /[\s/?#@\\%]/u.test(s)) fail();
  if (s.startsWith('[') && s.endsWith(']')) s=s.slice(1,-1);
  if (s.includes(':')) {
    if (!/^[\da-f:.]+$/i.test(s)) fail();
    let host;try {host=new URL('http://['+s+']/').hostname;}catch{fail();}
    return host.slice(1,-1);
  }
  if (/^[\d.]+$/.test(s)) {
    const parts=s.split('.');
    if(parts.length!==4 || parts.some(p=>! /^(0|[1-9]\d{0,2})$/.test(p)||+p>255)) fail();
    return s;
  }
  if(!s.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)))fail();
  return s.toLowerCase();
}
function domain(s){ const out=hostname(s); if(out.includes(':') || /^[\d.]+$/.test(out))fail();return out; }
function pathValue(v) {
  clean(v,1024);if(!v.startsWith('/') || v.startsWith('//') || /[\\#]/.test(v) || /%(?![0-9a-f]{2})|%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(v))fail();return v;
}
const finger=['chrome','firefox','safari','ios','android','edge','360','qq','random','randomized'];
const alpnSet=['h2','http/1.1','h3'];
const modes=['auto','packet-up','stream-up','stream-one'];
function enumValue(v,choices){if(!choices.includes(v))fail();return v;}
function safeExtra(input) {
  keys(input,['xPaddingBytes','scMaxEachPostBytes','scMinPostsIntervalMs','scStreamUpServerSecs','scMaxBufferedPosts','noGRPCHeader','noSSEHeader']);
  const out={};
  for(const [k,v] of Object.entries(input)){
    if (k.startsWith('no')) {if(typeof v!=='boolean')fail(); }
    else if(k==='scMaxBufferedPosts') { if(!Number.isInteger(v)||v<0||v>1000000)fail(); }
    else if (!(Number.isSafeInteger(v)&&v>=0&&v<=2147483647) &&
      !(typeof v==='string' && /^\d{1,9}(?:-\d{1,9})?$/.test(v) && (!v.includes('-')||+v.split('-')[0]<=+v.split('-')[1])))fail();
    out[k]=v;
  }
  return out;
}
export function normalizeClient(input) {
  const base=['transport','address','port','sni','flow','fingerprint'];
  const r=input?.transport==='reality'; if(!r && input?.transport!=='xhttp')fail();
  keys(input,[...base,...(r?['public_key','short_id','spider_x']:['path','host','mode','alpn','extra'])]);
  const {port}=input;if(!Number.isInteger(port)||port<1||port>65535)fail();
  const c={transport:input.transport,address:hostname(input.address),port,sni:domain(input.sni),flow:enumValue(input.flow??'',r?['','xtls-rprx-vision']:[''])};
  if(input.fingerprint!==undefined)c.fingerprint=enumValue(input.fingerprint,finger);
  if(r) {
    if(typeof input.public_key!=='string'|| !/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(input.public_key))fail();
    c.public_key=input.public_key;
    const sid=input.short_id??'';if(typeof sid!=='string'||! /^(?:[0-9a-f]{2}){0,8}$/i.test(sid))fail();c.short_id=sid.toLowerCase();
    if(input.spider_x!==undefined)c.spider_x=pathValue(input.spider_x);
  } else {
    c.path=pathValue(input.path??'/');
    if(input.host!==undefined)c.host=hostname(input.host);
    if(input.mode!==undefined)c.mode=enumValue(input.mode,modes);
    if(input.alpn!==undefined){
      if(!Array.isArray(input.alpn)||!input.alpn.length||input.alpn.length>3||new Set(input.alpn).size!==input.alpn.length)fail();
      c.alpn=input.alpn.map(a=>enumValue(a,alpnSet));
    }
    if(input.extra!==undefined)c.extra=safeExtra(input.extra);
  }
  return c;
}
export function clientProfile(input) {
  const c=normalizeClient(input);
  const optional=(key,v)=>v===undefined?{}:{[key]:v};
  const stream=c.transport==='reality'?{network:'raw',security:'reality',realitySettings:{serverName:c.sni,publicKey:c.public_key,shortId:c.short_id,...optional('fingerprint',c.fingerprint),...optional('spiderX',c.spider_x)}}:{
    network:'xhttp',security:'tls',tlsSettings:{serverName:c.sni,...optional('fingerprint',c.fingerprint),...optional('alpn',c.alpn)},
    xhttpSettings:{path:c.path,...optional('host',c.host),...optional('mode',c.mode),...optional('extra',c.extra)}};
  const onexray={outbounds:[{tag:'proxy',protocol:'vless',settings:{vnext:[{address:c.address,port:c.port,users:[{id:'{{UUID}}',encryption:'none',...(c.flow?{flow:c.flow}:{})}]}]},streamSettings:stream}]};
  const happ={...structuredClone(onexray),inbounds:[{tag:'mixed',listen:'127.0.0.1',port:10808,protocol:'socks',settings:{udp:true}}]};
  return {onexray,happ};
}
// Enrollment permits editing client transport, a local ingress, or simple DNS; arbitrary server
// objects and headers never get serialized even from the advanced draft. Legacy editor is separate.
export function inspectDraft(p) {
  keys(p,['inbounds','outbounds','dns']);
  if(p.dns!==undefined){keys(p.dns,['servers']);if(!Array.isArray(p.dns.servers)||!p.dns.servers.length||p.dns.servers.length>8)fail();p.dns.servers.forEach(hostname);}
  if(p.inbounds!==undefined){
    if(!Array.isArray(p.inbounds)||p.inbounds.length>2)fail();
    for(const i of p.inbounds){keys(i,['tag','protocol','listen','port','settings']);if(i.listen!=='127.0.0.1'||!['socks','http'].includes(i.protocol)||!Number.isInteger(i.port)||i.port<1||i.port>65535)fail();
      if(i.tag!==undefined && !/^[\w.-]{1,48}$/.test(clean(i.tag,48)))fail();if(i.settings!==undefined){keys(i.settings,['udp','auth']);if(i.settings.udp!==undefined&&typeof i.settings.udp!=='boolean'||i.settings.auth!==undefined&&i.settings.auth!=='noauth')fail();}}
  }
  if(!Array.isArray(p.outbounds)||p.outbounds.length!==1)fail();const o=keys(p.outbounds[0],['tag','protocol','settings','streamSettings']);
  if(o.protocol!=='vless'||(o.tag!==undefined&&!/^[\w.-]{1,48}$/.test(clean(o.tag,48))))fail();
  const ns=Array.isArray(o.settings?.vnext);if(ns)keys(o.settings,['vnext']);
  const ep=ns?o.settings.vnext[0]:o.settings; if(ns){if(o.settings.vnext.length!==1)fail();keys(ep,['address','port','users']);if(!Array.isArray(ep.users)||ep.users.length!==1)fail();}
  const u=ns?ep.users[0]:ep;keys(u,ns?['id','encryption','flow']:['id','encryption','flow','address','port']);
  if(u.id!=='{{UUID}}'||u.encryption!=='none'||JSON.stringify(p).split('{{UUID}}').length!==2)fail();
  const s=o.streamSettings;const reality=s?.security==='reality';keys(s,reality?['network','security','realitySettings']:['network','security','tlsSettings','xhttpSettings']);
  if(reality?!['raw','tcp'].includes(s.network):s.security!=='tls'||s.network!=='xhttp')fail();
  const t=reality?s.realitySettings:s.tlsSettings;keys(t,reality?['serverName','publicKey','password','shortId','spiderX','fingerprint','allowInsecure']:['serverName','fingerprint','allowInsecure','alpn']);
  if(t.allowInsecure!==undefined&&t.allowInsecure!==false || t.publicKey&&t.password&&t.publicKey!==t.password)fail();
  const x=reality?{}:keys(s.xhttpSettings,['path','mode','host','extra']);
  return normalizeClient(Object.fromEntries(Object.entries({transport:reality?'reality':'xhttp',address:ep.address,port:ep.port,sni:t.serverName,flow:u.flow??'',fingerprint:t.fingerprint,
    ...(reality?{public_key:t.publicKey??t.password,short_id:t.shortId,spider_x:t.spiderX}:{path:x.path,mode:x.mode,host:x.host,alpn:t.alpn,extra:x.extra})}).filter(([,v])=>v!==undefined)));
}
