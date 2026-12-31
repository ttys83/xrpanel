import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { normalizeNodeModel } from '../public/client-model.js';
import { parseVless } from '../public/vless-import.js';
const bundle = await build({stdin:{contents:"export * from './src/node-model.ts'; export * from './src/routing.ts'; export * from './src/happ.ts'; export * from './src/geodata.ts'; export * from './src/enrollment-model.ts';",resolveDir:process.cwd()},bundle:true,format:'esm',write:false,platform:'node'});
const m=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const cred='00000000-0000-4000-8000-000000000057';
const model={version:1,transport:'xhttp',address:'vpn.example',port:443,sni:'edge.example',path:'/closed-path',mode:'packet-up',host:'edge.example',alpn:['h2'],fingerprint:'chrome',extra:{xPaddingBytes:'100-1000'}};
test('standard model creates a consistent flat outbound and VLESS link in every format',()=>{
 const n=normalizeNodeModel(model);
 const p=m.generateNodeProfile(n,'onexray',cred,'node');
 const h=m.generateNodeProfile(n,'happ',cred,'node');
 assert.deepEqual(p.outbounds[0],h.outbounds[0]);
 assert.deepEqual(p.outbounds[0].settings,{address:n.address,port:443,id:cred,encryption:'none'});
 const parsed=parseVless(m.generateNodeLink(n,cred,'node')).client;delete parsed.flow;
 assert.deepEqual({...parsed,version:1},n);
 for(const bad of [{...model,transport:'reality'},{...model,path:'/'},{...model,address:'127.0.0.1'},{...model,extra:{headers:{Authorization:'secret'}}},{...model,clients:{happ:{dns:{servers:['8.8.8.8']}}}}])assert.throws(()=>normalizeNodeModel(bad));
});
const row=(one,happ=one)=>({id:'node-id',label:'node',inbound:'inside',transport:'xhttp',flow:'',onexray:JSON.stringify(one),happ:JSON.stringify(happ)});
test('conversion retains normalized transport and per-format policy, source revision must change with source',async()=>{
 const p=m.generateNodeProfile(model,'onexray','{{UUID}}','node');
 const h=m.generateNodeProfile(model,'happ','{{UUID}}','node');
 p.dns={servers:['1.1.1.1']};h.inbounds=[{tag:'mixed',listen:'127.0.0.1',port:10808,protocol:'socks',settings:{udp:true}}];
 const r=row(p,h), out=m.convertLegacyNode(r);
 assert.equal(out.status,'verification_required');
 assert.deepEqual(out.issues.map(x=>x.code),['standard_not_verified','client_not_verified']);
 assert.equal(out.model.clients.onexray.dns.servers[0],'1.1.1.1');
 assert.deepEqual(m.generateNodeProfile(out.model,'happ','{{UUID}}','node'),h);
 const rev=await m.nodeSourceRevision(r);assert.match(rev,/^[A-Za-z0-9_-]{43}$/);
 assert.notEqual(rev,await m.nodeSourceRevision({...r,onexray:r.onexray+' '}));
 const nested=structuredClone(p);const s=nested.outbounds[0].settings;s.vnext=[{address:s.address,port:s.port,users:[{id:s.id,encryption:s.encryption}]}];for(const k of ['address','port','id','encryption'])delete s[k];
 assert.deepEqual(m.convertLegacyNode(row(nested,h)).model,out.model);
});
test('migration blocks mismatched/unsupported fields without leaking secrets',()=>{
 const a=m.generateNodeProfile(model,'onexray','{{UUID}}','node');
 const b=structuredClone(a);b.outbounds[0].streamSettings.xhttpSettings.path='/different-secret';
 const different=m.convertLegacyNode(row(a,b));assert.equal(different.status,'blocked');
 const report=JSON.stringify(different);assert.ok(!report.includes('different-secret')&&!report.includes(model.path)&&!report.includes('{{UUID}}'));
 for (const edit of [v=>v.outbounds[0].mux={enabled:true},v=>v.outbounds[0].settings.testpre=1,v=>v.dns={servers:[{address:'https://dns.example/query'}]},v=>v.outbounds[0].streamSettings.sockopt={dialerProxy:'foo'},v=>v.outbounds[0].settings.id=cred,v=>v.routing={rules:[{type:'field',network:'tcp',outboundTag:'direct'}]}]){
  const c=structuredClone(a);edit(c);
  assert.equal(m.convertLegacyNode(row(a,c)).status,'blocked');
 }
});
const rules={domains:['example.org'],ips:['192.0.2.0/24','2001:db8::/32'],geosite:['cn'],geoip:['cn']};
test('both route modes use OR lists and fallback order, including IPIfNonMatch',()=>{
 const p=m.generateNodeProfile(model,'onexray',cred,'node');
 for(const [mode,first,match] of [['exclude','vless','freedom'],['selective','freedom','vless']]){
  const c=m.compileRouting(p,rules,'tun',mode);
  assert.equal(c.outbounds[0].protocol,first);
  assert.equal(c.routing.domainStrategy,'IPIfNonMatch');
  assert.equal(c.routing.rules.length,2);
  assert.ok(c.routing.rules.every(r=>c.outbounds.find(o=>o.tag===r.outboundTag).protocol===match));
  assert.deepEqual(c.routing.rules.map(r=>r.domain??r.ip),[['domain:example.org','geosite:cn'],['192.0.2.0/24','2001:db8::/32','geoip:cn']]);
  assert.equal(c.inbounds[0].sniffing.routeOnly,true);
  const native=m.happNativeProfile(rules,mode);
  assert.equal(native.GlobalProxy,mode==='exclude'?'true':'false');
  assert.deepEqual(mode==='exclude'?native.DirectSites:native.ProxySites,['domain:example.org','geosite:cn']);
  const header=m.geoHeader(rules,mode);
  const payload=JSON.parse(atob(header.split('/').pop()));
  assert.ok((mode==='exclude'?payload.DirectIp:payload.ProxyIp).includes('geoip:cn'));
 }
 const headers={};m.happNativeRouting(null,headers);assert.equal(headers.routing,'happ://routing/off');assert.equal(headers['routing-enable'],'0');
 assert.throws(()=>m.readRules({domains:[],ips:[],geosite:[],geoip:[]},undefined,'selective'));
});
test('catalog validates pinned verified manifests and used categories, refuses incomplete pair and arbitrary URLs',()=>{
 const geo=m.bundledGeoCatalog;
 assert.equal(m.validateGeoCatalog(geo).version,geo.version);
 assert.throws(()=>m.validateGeoCatalog({...geo,geosite:{...geo.geosite,url:'https://evil.example/geo.dat'}}));
 assert.throws(()=>m.validateGeoCatalog({...geo,geoip:{...geo.geoip,sha256:'not-a-sha'}}));
 assert.throws(()=>m.validateGeoCatalog({...geo,geosite:{...geo.geosite,categories:['../bad']}}));
 assert.throws(()=>m.assertGeoCategories({...geo,geosite:{...geo.geosite,categories:['x']}},[rules]));
});

test('new agent descriptor keeps standard source evidence separate from local and external names',()=>{
 const candidate={tag:'inside',transport:'xhttp',listen:'127.0.0.1',port:20000,api_ok:true,flows:[''],snames:['edge.example'],short_ids:[],endpoint:'vpn.example',external_port:443,path:model.path,host:model.host,mode:model.mode,alpn:model.alpn,source:'installer',standard:{local_loopback:true,nginx_proxy:true,tls_ok:true,dns_ok:true,cert_expires_at:Date.now()+1000,checked_at:Date.now()}};
 const desc=m.descriptor({hostname:'vps',agent_version:'1.3.0',xray_version:'26.12.22',service_ok:true,api_ok:true,issue:'',candidates:[candidate],stats_ok:true,stats_issue:'',nginx_version:'1.26.3'});
 assert.equal(desc.candidates[0].standard.nginx_proxy,true);
 assert.equal(desc.stats_ok,true);assert.equal(desc.nginx_version,'1.26.3');
 assert.equal(desc.candidates[0].hints.address,'vpn.example');
 assert.equal(desc.candidates[0].port,20000);
 assert.equal(desc.candidates[0].hints.port,443);
 assert.equal(desc.candidates[0].source,'installer');
 const c={...model};delete c.version;c.flow='';
 assert.equal(m.profiles(c,desc.candidates[0]).model.transport,'xhttp');
 assert.equal(m.profiles({...c,path:'/different'},desc.candidates[0]).problem,'local_mismatch');
 const bad=structuredClone(candidate);bad.standard.raw_path='/secret';
 assert.throws(()=>m.descriptor({hostname:'vps',agent_version:'1.3.0',xray_version:'26.12.22',service_ok:true,api_ok:true,issue:'',candidates:[bad]}));
});
test('new health fields do not weaken privacy or reject access reports due to statistics metadata',()=>{
 const common={api_ok:true,inbound:'inside',agent_version:'1.3.0',xray_version:'26.12.22',issue:''};
 const h=m.checkHealth({...common,nginx_version:'1.26.3',checked_at:123456,stats_ok:true,stats_checked_at:123456,stats_issue:'',traffic_queue:4,stream_id:cred,traffic_last_seq:5},'inside');
 assert.equal(h.nginx_version,'1.26.3');assert.equal(h.stats_ok,true);assert.equal(h.traffic_last_seq,5);
 const invalid=m.checkHealth({...common,stats_ok:'bad-value',stats_issue:'/secret'},'inside');
 assert.equal(invalid.api_ok,true);assert.equal(invalid.stats_issue,undefined);assert.equal(invalid.stats_ok,undefined);
 assert.ok(!JSON.stringify(invalid).includes('/secret'));
});

test('GeoData header advertises categories for JSON without duplicating long explicit rules',()=>{
 const long={...rules,domains:Array.from({length:2000},(_,i)=>'long-'+('x'.repeat(48))+i+'.example.net')};
 const header=m.geoHeader(long,'selective');
 assert.ok(header.length<2048);
 const payload=JSON.parse(atob(header.split('/').pop()));
 assert.deepEqual(payload.ProxySites,['geosite:cn']);assert.deepEqual(payload.ProxyIp,['geoip:cn']);
 assert.equal(m.happNativeProfile(long,'selective').ProxySites.length,2001);
});
test('migration validates equivalence through its generated profiles and links, including missing transport tag',()=>{
 const p=m.generateNodeProfile(model,'onexray','{{UUID}}','node');
 delete p.outbounds[0].tag;
 p.outbounds[0].streamSettings.xhttpSettings.path='/secret%2Finner+name';
 const r=m.convertLegacyNode(row(p,p));
 assert.equal(r.status,'verification_required');
 const generated=m.generateNodeProfile(r.model,'onexray','{{UUID}}','node');
 assert.deepEqual(generated.outbounds[0].streamSettings,p.outbounds[0].streamSettings);
 assert.equal(generated.outbounds[0].tag,undefined);
 assert.equal(parseVless(m.generateNodeLink(r.model,cred,'node')).client.path,'/secret%2Finner+name');
});

test('Happ JSON compact policy metadata handles explicit-only rules without rejecting the existing URL',()=>{
 const long={...rules,geosite:[],geoip:[],domains:Array.from({length:2000},(_,i)=>'long-'+('x'.repeat(48))+i+'.example.net')};
 const header=m.happJsonRoutingHeader(long,'selective');
 assert.ok(header.length<2048);
 const payload=JSON.parse(atob(header.split('/').pop()));
 assert.equal(payload.GlobalProxy,'false');assert.deepEqual(payload.ProxySites,[]);assert.deepEqual(payload.ProxyIp,[]);
 assert.equal(payload.Geoipurl,undefined);
 assert.equal(m.geoHeader(long,'selective'),undefined);
 assert.equal(m.readRules(long,undefined,'selective').domains.length,2000);
});
test('route validation refuses actual GeoData metadata exceeding Hap JSON header bound',()=>{
 const categories=Array.from({length:400},(_,i)=>'long-category-'+('x'.repeat(48))+i);
 const catalog={...m.bundledGeoCatalog,geosite:{...m.bundledGeoCatalog.geosite,categories}};
 const big={domains:[],ips:[],geosite:categories,geoip:[]};
 assert.throws(()=>m.readRules(big,catalog,'selective'),e=>e.code==='geodata_metadata_too_large');
 assert.throws(()=>m.happJsonRoutingHeader(big,'selective',catalog),e=>e.code==='geodata_metadata_too_large');
});
