import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes } from 'node:crypto';
import { build } from 'esbuild';
import { convertV4MiniflareOptions, Miniflare } from 'miniflare';
import metadata from '../agent/release.json' with {type:'json'};
export const token=()=>randomBytes(32).toString('base64url'), digest=s=>createHash('sha256').update(s).digest('base64url');
export const client={transport:'xhttp',address:'vps.example',port:443,sni:'edge.example',path:'/external',flow:'',mode:'packet-up',alpn:['h2']};
export const descriptor={hostname:'ams-01',agent_version:'1.2.0',xray_version:'26.11.9',service_ok:true,api_ok:true,issue:'',candidates:[
 {tag:'inside',transport:'xhttp',listen:'127.0.0.1',port:20000,api_ok:true,flows:[''],snames:[],short_ids:[]}]};
export async function fixture(opts={}, {fixedNow,releaseMetadata,latest=true}={}) {
 // Only opt-in test bundles use a frozen application clock; the production
 // source and the actual D1 engine are unchanged.
 const clock=fixedNow===undefined?{}:{define:{'Date.now':'__fixtureNow'},banner:{js:'const __fixtureNow=()=>'+JSON.stringify(fixedNow)+';'}};
 // Tests can exercise a future or malformed repository metadata file without
 // touching the canonical source or making it configurable at runtime.
 const plugins=releaseMetadata===undefined?[]:[{name:'fixture-agent-release',setup(b){
  b.onResolve({filter:/agent\/release\.json$/},()=>({path:'agent-release',namespace:'fixture-agent-release'}));
  b.onLoad({filter:/.*/,namespace:'fixture-agent-release'},()=>({contents:JSON.stringify(releaseMetadata),loader:'json'}));
 }}];
 const bundle=await build({entryPoints:['src/index.ts'],bundle:true,write:false,format:'esm',target:'es2022',plugins,...clock});
 const mf=new Miniflare(convertV4MiniflareOptions({host:'127.0.0.1',port:0,modules:[{type:'ESModule',path:path.resolve('entry.js'),contents:bundle.outputFiles[0].text}],compatibilityDate:'2026-12-01',d1Databases:{DB:'onboarding'},serviceBindings:{ASSETS:async req=>{
 const p=new URL(req.url).pathname, file=p==='/'?'index.html':p.slice(1);return new Response(await readFile('public/'+file),{headers:{'Content-Type':p==='/'?'text/html':p.endsWith('.js')?'application/javascript':'text/css'}});
 }},bindings:{ADMIN_HOST:'admin.example',PUBLIC_HOST:'sub.example',ACCESS_ISSUER:'',ACCESS_AUDIENCE:'',ADMIN_EMAILS:'',DATA_KEY_V1:Buffer.alloc(32,23).toString('base64'),LOCAL_ADMIN_PASSWORD:'local-test',AGENT_RELEASE_VERSION:metadata.version,AGENT_INSTALLER_SHA256:'a'.repeat(64),...opts}}));
 const db=await mf.getD1Database('DB'),applied=new Set();const migrate=async n=>{if(applied.has(n))return;const sql=await readFile('migrations/'+n,'utf8');await db.batch(sql.split(';').map(s=>s.trim()).filter(Boolean).map(s=>db.prepare(s)));applied.add(n);};
 await migrate('0001_init.sql');await migrate('0002_route_sets.sql');if(latest){await migrate('0003_onboarding.sql');await migrate('0004_lifecycle_traffic.sql');}const origin=String(await mf.ready).replace(/\/$/,'');
 async function request(url,method='GET',body,bearer,extra={}){const headers={Origin:origin,...(bearer?{Authorization:'Bearer '+bearer}:{Authorization:'Basic '+Buffer.from('admin:local-test').toString('base64')}),...extra};if(body!==undefined)headers['Content-Type']='application/json';
  const r=await mf.dispatchFetch(origin+url,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json(),headers:r.headers};}
 return {mf,db,migrate,origin,request,admin:(p,...v)=>request('/api/v1/admin/'+p,...v),pub:(p,b,k)=>request('/api/v1/enroll/'+p,'POST',b,k)};
}
