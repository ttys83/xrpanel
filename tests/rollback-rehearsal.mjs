/* Local synthetic migration/rollback rehearsal. Usage:
 * node tests/rollback-rehearsal.mjs /path/to/verified-1.2.2-checkout
 * The same isolated D1 disk is reopened by both real Worker bundles. */
import assert from 'node:assert/strict';
import path from 'node:path';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {build} from 'esbuild';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const old=process.argv[2];if(!old)throw Error('Supply verified baseline checkout');
const current=process.cwd(),d1=await mkdtemp(path.join(tmpdir(),'xrpanel-rollback-'));
const metadata=await readFile(path.join(old,'package.json'),'utf8');assert.equal(JSON.parse(metadata).version,'1.2.2');
const legacyPin='7749228923d72c06aa5b8d596665e36477090faf23dc1c64899c819e8ef3f8bf';
let instance;
async function worker(root){
 const bundle=await build({entryPoints:[path.resolve(root,'src/index.ts')],bundle:true,write:false,format:'esm',target:'es2022'});
 const mf=new Miniflare(convertV4MiniflareOptions({host:'127.0.0.1',port:0,modules:[{type:'ESModule',path:path.resolve(current,'entry.js'),contents:bundle.outputFiles[0].text}],compatibilityDate:'2026-12-01',d1Databases:{DB:'rollback'},resourcePersistencePath:d1,serviceBindings:{ASSETS:()=>new Response('')},bindings:{ADMIN_HOST:'admin.example',PUBLIC_HOST:'sub.example',ACCESS_ISSUER:'',ACCESS_AUDIENCE:'',ADMIN_EMAILS:'',DATA_KEY_V1:Buffer.alloc(32,23).toString('base64'),LOCAL_ADMIN_PASSWORD:'local-test',AGENT_RELEASE_VERSION:'1.2.1',AGENT_INSTALLER_SHA256:legacyPin}}));
 instance=mf;const db=await mf.getD1Database('DB'),origin=String(await mf.ready).replace(/\/$/,'');
 async function request(url,method='GET',body,bearer){const headers={Origin:origin,Authorization:bearer?'Bearer '+bearer:'Basic '+Buffer.from('admin:local-test').toString('base64')};if(body!==undefined)headers['Content-Type']='application/json';const r=await mf.dispatchFetch(origin+url,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});return {status:r.status,data:await r.json()};}
 return {mf,db,request,admin:(p,...v)=>request('/api/v1/admin/'+p,...v),migrate:async file=>{const s=await readFile(path.join(root,'migrations',file),'utf8');await db.batch(s.split(';').map(x=>x.trim()).filter(Boolean).map(x=>db.prepare(x)));}};
}
try{
 let f=await worker(old);for(const n of ['0001_init.sql','0002_route_sets.sql','0003_onboarding.sql'])await f.migrate(n);
 const template={outbounds:[{tag:'proxy',protocol:'vless',settings:{address:'legacy.example',port:443,id:'{{UUID}}',encryption:'none'},streamSettings:{network:'xhttp',security:'tls',tlsSettings:{serverName:'legacy.example'},xhttpSettings:{path:'/test-only'}}}]};
 const n=await f.admin('nodes','POST',{label:'legacy',inbound:'inside',transport:'xhttp',onexray:template,happ:template});assert.equal(n.status,201);
 const u=await f.admin('users','POST',{name:'old user',enabled:true,expires_at:null,nodes:[n.data.id],route_set_id:null});assert.equal(u.status,201);
 const initial=await f.request('/api/v1/agent/state','GET',undefined,n.data.key),oldEntry=initial.data.entries[0];
 assert.equal((await f.request('/api/v1/agent/report','POST',{entries:[{user_id:u.data.id,version:oldEntry.version,status:'ready'}]},n.data.key)).status,200);
 const state=await f.request('/api/v1/agent/state','GET',undefined,n.data.key);
 const before=await f.request('/sub/'+u.data.token+'?format=onexray');assert.equal(before.status,200);
 const links=(await f.admin('users/'+u.data.id+'/link')).data;
 await f.mf.dispose();f=await worker(current);
 await f.migrate('0004_lifecycle_traffic.sql');
 const pre=(await f.admin('models/preflight')).data;
 const model={version:1,transport:'xhttp',address:'legacy.example',port:443,sni:'legacy.example',path:'/test-only',clients:{onexray:{tag:'proxy'},happ:{tag:'proxy'}}},row=pre.nodes[0];
 const plan={version:1,source_revision:pre.source_revision,nodes:[{id:n.data.id,revision:row.revision,model,evidence:{id:n.data.id,revision:row.revision,inbound:'inside',standard_verified:true,client_verified:true}}]};
 // Attestation here is synthetic test fixture only, never production evidence.
 assert.equal((await f.admin('models/apply','POST',plan)).status,200);
 assert.equal((await f.admin('models/apply','POST',plan)).status,200);
 const after=await f.request('/sub/'+u.data.token+'?format=onexray');assert.equal(after.status,200);assert.deepEqual(after.data,before.data);
 const linkAfter=(await f.admin('users/'+u.data.id+'/link')).data;
 assert.equal(linkAfter.token,links.token);assert.deepEqual(Object.fromEntries(new URL(linkAfter.vless[0].url).searchParams),Object.fromEntries(new URL(links.vless[0].url).searchParams));assert.equal(new URL(linkAfter.vless[0].url).username,new URL(links.vless[0].url).username);
 assert.equal((await f.admin('state')).data.agentRelease.tag,'v1.2.1');
 await f.mf.dispose();f=await worker(old);
 // Tested rollback before any new lifecycle/routing/traffic writes.
 const rolled=await f.request('/sub/'+u.data.token+'?format=onexray');assert.deepEqual(rolled,before);
 const recovered=await f.request('/api/v1/agent/state','GET',undefined,n.data.key);assert.deepEqual(recovered,state);
 await f.mf.dispose();f=await worker(current);
 const selective=await f.admin('routes','POST',{name:'selective',mode:'selective',domains:['example.org'],ips:[],geosite:[],geoip:[]});assert.equal(selective.status,201);
 const changed=await f.admin('users/'+u.data.id,'PATCH',{name:'old user',enabled:true,expires_at:null,nodes:[n.data.id],route_set_id:selective.data.id,version:1});assert.equal(changed.status,200);
 const selected=await f.request('/sub/'+u.data.token+'?format=onexray');assert.equal(selected.data[0].outbounds[0].protocol,'freedom');
 await f.mf.dispose();f=await worker(old);
 const unsafe=await f.request('/sub/'+u.data.token+'?format=onexray');assert.notEqual(unsafe.data[0].outbounds[0].protocol,'freedom');
 console.log('PASS: additive D1 rollback before new writes; old URL/UUID/key preserved; post-selective 1.2.2 rollback demonstrably unsafe.');
}finally{await instance?.dispose();await rm(d1,{recursive:true,force:true});}
