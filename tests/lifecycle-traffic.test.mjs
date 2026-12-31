import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {fixture,token,digest} from './onboarding-fixture.mjs';

const hour = 3600000, now = Date.now(), at = Math.floor(now/hour)*hour-hour;
const model={version:1,transport:'xhttp',address:'vpn.example',port:443,sni:'vpn.example',path:'/private'};
const onexray={outbounds:[{tag:'proxy',protocol:'vless',settings:{address:'vpn.example',port:443,id:'{{UUID}}',encryption:'none'},streamSettings:{network:'xhttp',security:'tls',tlsSettings:{serverName:'vpn.example'},xhttpSettings:{path:'/private'}}}]};
let f;
async function setup(t) {
 f=await fixture({},{latest:false}); t.after(()=>f.mf.dispose());
 await f.migrate('0003_onboarding.sql');
 // Tests on a genuine pre-1.3.0 instance before adding new schema.
 const info={id:crypto.randomUUID(),key:token()};
 await f.db.prepare('INSERT INTO nodes(id,label,inbound,transport,flow,onexray,happ,key_hash) VALUES(?,?,?,?,?,?,?,?)').bind(info.id,'legacy','inside','xhttp','',JSON.stringify(onexray),JSON.stringify(onexray),digest(info.key)).run();
 const before=await f.db.prepare('SELECT * FROM nodes WHERE id=?').bind(info.id).first();
 await f.migrate('0004_lifecycle_traffic.sql');
 const after=await f.db.prepare('SELECT id,label,inbound,transport,flow,onexray,happ,key_hash,last_seen FROM nodes WHERE id=?').bind(info.id).first();
 assert.deepEqual(after,before);
 const node={data:info};
 const user=await f.admin('users','POST',{name:'Private name',enabled:true,expires_at:null,nodes:[node.data.id]}); assert.equal(user.status,201);
 const result={node:node.data,user:user.data};

 return result;
}
const state=(n)=>f.request('/api/v1/agent/state','GET',undefined,n.key);
const report=(n,u,version,status)=>f.request('/api/v1/agent/report','POST',{entries:[{user_id:u.id,version,status}]},n.key);
const packet=(s,seq,samples)=>{const payload=JSON.stringify({samples});return {stream_id:s,seq,payload,digest:createHash('sha256').update(payload).digest('hex')};};
const upload=(n,p)=>f.request('/api/v1/agent/traffic','POST',p,n.key);

test('transactional receipt, duplicates, conflict and archive with old agent tombstone',async t=>{
 const {node,user}=await setup(t); const old=(await state(node)).data.entries[0];
 const s=crypto.randomUUID(); const p=packet(s,1,[{user_id:user.id,from:at,to:at+hour,upload:123,download:456,complete:true,reason:null}]);
 const replies=await Promise.all([upload(node,p),upload(node,p)]);
 assert.deepEqual(replies.map(r=>r.status),[200,200]); assert.deepEqual(replies[0].data,replies[1].data);
 const bad=packet(s,1,[{user_id:user.id,from:at,to:at+hour,upload:999,download:0,complete:true,reason:null}]);
 assert.equal((await upload(node,bad)).status,409);
 assert.equal((await report(node,user,old.version,'ready')).status,200);
 const remove=await f.admin('users/'+user.id,'DELETE',{version:1}); assert.equal(remove.status,200);
 const view=(await state(node)).data.entries[0];
 assert.equal(view.uuid,old.uuid);assert.equal(view.active,false);assert.ok(view.version>old.version);
 assert.equal((await state(node)).status,200);
 assert.equal((await report(node,user,old.version,'removed')).data.applied[0],false);
 assert.equal((await f.admin('state')).data.users.find(u=>u.id===user.id).lifecycle,'deleting');
 assert.equal((await report(node,user,view.version,'removed')).data.applied[0],true);
 assert.equal((await f.admin('state')).data.users.find(u=>u.id===user.id),undefined);
 const tomb=(await state(node)).data.entries[0];assert.equal(tomb.uuid,old.uuid);assert.equal(tomb.active,false);
 const archive=(await f.admin('archive')).data;assert.ok(archive.users.some(u=>u.id===user.id)); assert.ok(!JSON.stringify(archive).includes('Private name'));
 const traffic=(await f.admin('users/'+user.id+'/traffic?from='+at+'&to='+(at+hour)+'&granularity=hour')).data;
 assert.equal(traffic.total.upload,123);assert.equal(traffic.total.download,456);
 const row=await f.db.prepare('select name,enabled,token_cipher from users where id=?').bind(user.id).first();
 assert.deepEqual(row,{name:'',enabled:0,token_cipher:''});
 const late=packet(s,2,[{user_id:user.id,from:at+hour,to:at+hour+1000,upload:1,download:2,complete:false,reason:'gap'}]);
 assert.equal((await upload(node,late)).status,200);
});

test('wrong agent cannot submit someone else assignment; retirement waits for acknowledgement, reconnect revokes old key',async t=>{
 const {node,user}=await setup(t);
 const other=await f.admin('nodes','POST',{label:'other',inbound:'inside',model});assert.equal(other.status,201);
 const p=packet(crypto.randomUUID(),1,[{user_id:user.id,from:at,to:at+hour,upload:1,download:2,complete:true,reason:null}]);
 assert.equal((await upload(other.data,p)).status,403);
 const reconnect=await f.admin('nodes/'+node.id+'/reconnect','POST',{revision:1});assert.equal(reconnect.status,200);
 assert.equal((await state(node)).status,401);
 const n={id:node.id,key:reconnect.data.key}; const cur=(await state(n)).data.entries[0];
 assert.equal((await report(n,user,cur.version,'ready')).status,200);
 const retire=await f.admin('nodes/'+node.id+'/retire','POST',{revision:reconnect.data.revision});assert.equal(retire.status,200);
 const inactive=(await state(n)).data.entries[0];assert.equal(inactive.active,false);assert.ok(inactive.version>cur.version);
 assert.equal((await f.admin('state')).data.nodes.find(v=>v.id===n.id).lifecycle,'retiring');
 assert.equal((await report(n,user,inactive.version,'removed')).status,200);
 assert.equal((await state(n)).status,401);
 assert.ok((await f.admin('archive')).data.nodes.some(v=>v.id===n.id));
});
test('model cutover refuses stale or missing proof and generates only structured subscriptions',async t=>{
 const {node,user}=await setup(t);
 const pre=await f.admin('models/preflight');assert.equal(pre.status,200);
 const row=pre.data.nodes.find(n=>n.id===node.id);
 assert.equal(row.status,'verification_required');assert.ok(!JSON.stringify(row).includes('/private'));
 const evidence={id:node.id,revision:row.revision,inbound:'inside',standard_verified:true,client_verified:true};
 const item={id:node.id,revision:row.revision,model:{...model,clients:{onexray:{tag:'proxy'},happ:{tag:'proxy'}}},evidence};
 const ev={version:1,source_revision:pre.data.source_revision,nodes:[item]};
 for(const denied of [{...item,evidence:undefined},{...item,evidence:{...evidence,revision:'stale'}},{...item,evidence:{...evidence,inbound:'different'}},{...item,evidence:{...evidence,standard_verified:false}},{...item,evidence:{...evidence,client_verified:false}}]){
  const rejected=await f.admin('models/apply','POST',{...ev,nodes:[denied]});
  assert.equal(rejected.status,409);assert.equal(rejected.data.error,'model_verification_required');
 }
 assert.equal((await f.db.prepare('SELECT model FROM nodes WHERE id=?').bind(node.id).first()).model,null);
 assert.equal((await f.admin('models/apply','POST',{...ev,source_revision:'stale'})).status,409);
 assert.equal((await f.admin('models/apply','POST',ev)).status,200);
 const cur=(await state(node)).data.entries[0];await report(node,user,cur.version,'ready');
 const sub=await f.request('/sub/'+user.token+'?format=onexray');assert.equal(sub.status,200);assert.equal(sub.data[0].outbounds[0].settings.id,cur.uuid);
 const get=await f.admin('nodes/'+node.id+'/config');assert.equal(get.data.model.path,'/private');
 assert.equal((await f.admin('routes','POST',{name:'selective',mode:'selective',domains:[],ips:[],geosite:[],geoip:[]})).status,400);
 const route=await f.admin('routes','POST',{name:'selective',mode:'selective',domains:['example.org'],ips:[],geosite:[],geoip:[]});assert.equal(route.status,201);
 const preview=await f.admin('routes/preview','POST',{node_id:node.id,format:'onexray',mode:'selective',domains:['example.org'],ips:[],geosite:[],geoip:[]});assert.equal(preview.status,200);
 assert.equal(preview.data.default_outbound,preview.data.direct_outbound);
});

test('late receipt survives hourly retention, zeros and quota exhaustion do not block access',async t=>{
 const {node,user}=await setup(t);const stream=crypto.randomUUID();
 const old=at-91*24*hour, sample={user_id:user.id,from:old,to:old+hour,upload:0,download:0,complete:true,reason:null};
 const zero=packet(stream,1,[sample]);assert.equal((await upload(node,zero)).status,200);
 assert.equal((await f.db.prepare('SELECT count(*) AS n FROM traffic_hour WHERE user_id=?').bind(user.id).first()).n,0);
 const historic=(await f.admin('users/'+user.id+'/traffic?from='+old+'&to='+(old+hour)+'&granularity=hour')).data;
 assert.equal(historic.granularity,'day');assert.equal(historic.total.upload,0);assert.notEqual(historic.total.status,'no_data');
 await f.db.prepare('UPDATE traffic_budget SET spent=999999').run();
 assert.equal((await upload(node,zero)).status,200,'duplicate ACK after quota exhausted');
 const fresh=packet(stream,2,[{...sample,from:at,to:at+hour,upload:42}]);assert.equal((await upload(node,fresh)).status,429);
 const current=(await state(node)).data.entries[0];assert.equal((await report(node,user,current.version,'ready')).data.applied[0],true);
 const deactivation=await f.admin('users/'+user.id+'/deactivate','POST',{version:1});assert.equal(deactivation.status,200);
 assert.equal((await f.request('/sub/'+user.token+'?format=onexray')).status,404);
 const inactive=(await state(node)).data.entries[0];assert.equal(inactive.active,false);assert.equal((await report(node,user,inactive.version,'removed')).data.applied[0],true);
});
test('retired node control key cannot access state; pre-bounded drain can deliver delayed data',async t=>{
 const {node,user}=await setup(t);const stream=crypto.randomUUID(),drainToken=token();
 const cur=(await state(node)).data.entries[0];
 const health={api_ok:true,inbound:'inside',agent_version:'1.3.0',xray_version:'26.12.22',issue:'',stream_id:stream,traffic_last_seq:2,traffic_queue:2,stats_ok:true,nginx_version:'1.26.3',tls_ok:true};
 const send=(version,status)=>f.request('/api/v1/agent/report','POST',{entries:[{user_id:user.id,version,status}],health},node.key);
 assert.equal((await send(cur.version,'ready')).status,200);
 const n=(await f.admin('state')).data.nodes.find(v=>v.id===node.id);assert.equal(n.nginx_version,'1.26.3');assert.equal(n.tls_ok,1);
 await f.admin('nodes/'+node.id+'/retire','POST',{revision:n.revision});
 const inactive=(await state(node)).data.entries[0];assert.equal((await send(inactive.version,'removed')).status,200);
 assert.equal((await state(node)).status,401);
 const reg=(key,max)=>f.request('/api/v1/agent/traffic/drain','POST',{stream_id:stream,seq:max,token_hash:digest(drainToken)},key);
 assert.equal((await reg(node.key,2)).status,200);
 assert.equal((await reg(node.key,3)).status,401);
 const sam={user_id:user.id,from:at,to:at+hour,upload:1,download:2,complete:true,reason:null};
 const packet1=packet(stream,1,[sam]),packet2=packet(stream,2,[sam]),packet3=packet(stream,3,[sam]);
 assert.equal((await upload(node,packet1)).status,401);
 const drain={key:drainToken};
 assert.equal((await state(drain)).status,401);
 assert.equal((await upload(drain,packet3)).status,401);
 const afterRetire=packet(stream,1,[{...sam,from:Date.now()+359000,to:Date.now()+360000,complete:false,reason:'gap'}]);
 assert.equal((await upload(drain,afterRetire)).status,400);
 assert.equal((await upload(drain,packet1)).status,200);
 assert.equal((await upload(drain,packet2)).status,200);
 assert.equal((await upload(drain,packet2)).status,200);
 assert.equal((await f.admin('archive')).data.nodes.find(n=>n.id===node.id).traffic_drain,'complete');
});
test('retirement cannot be forced without explicit verified local removal',async t=>{
 const {node,user}=await setup(t);
 assert.equal((await f.admin('nodes/'+node.id+'/retire','POST',{revision:1})).status,200);
 const endpoint='nodes/'+node.id+'/retire/confirm';
 assert.equal((await f.admin(endpoint,'POST',{revision:2})).status,400);
 assert.equal((await f.admin(endpoint,'POST',{revision:2,confirmed:true,proof:'local_revocation_verified'})).status,200);
 assert.equal((await state(node)).status,401);
 assert.equal((await f.db.prepare('SELECT revoke_source FROM assignments WHERE user_id=?').bind(user.id).first()).revoke_source,'manual');
});
test('GeoData switches only verified compatible pair, rollback increments activation time',async t=>{
 await setup(t);
 const a='202612251200',b='202612261200',c='202612271200';
 const base=JSON.parse(await (await import('node:fs/promises')).readFile('src/geodata.json','utf8'));
 const geo=(version,cats)=>({version,...Object.fromEntries(['geoip','geosite'].map(k=>[k,{url:'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/'+version+'/'+k+'.dat',sha256:'a'.repeat(64),categories:cats}]))});
 for(const [v,cats] of [[a,['private']],[b,['private','test']],[c,['test']]])await f.db.prepare('INSERT INTO geodata_releases VALUES(?,?,?)').bind(v,JSON.stringify(geo(v,cats)),Date.now()).run();
 const available=v=>f.db.prepare('UPDATE geodata_state SET available_version=? WHERE id=1').bind(v).run();
 await available(a);assert.equal((await f.admin('geodata/activate','POST',{version:c})).status,409);
 assert.equal((await f.admin('geodata/activate','POST',{version:a})).status,409,'cannot activate before verified rollback artifact');
 await f.db.prepare('INSERT INTO geodata_releases VALUES(?,?,?)').bind(base.version,JSON.stringify(base),Date.now()).run();
 const first=await f.admin('geodata/activate','POST',{version:a});assert.equal(first.status,200);
 const route=await f.admin('routes','POST',{name:'uses category',mode:'exclude',domains:[],ips:[],geosite:['private'],geoip:[]});assert.equal(route.status,201);
 await available(c);assert.equal((await f.admin('geodata/activate','POST',{version:c})).status,409);assert.equal((await f.admin('geodata')).data.active,a);
 await available(b);let next=await f.admin('geodata/activate','POST',{version:b});assert.equal(next.status,200);assert.equal(next.data.previous,a);
 const rollback=await f.admin('geodata/rollback','POST',{});assert.equal(rollback.status,200);assert.equal(rollback.data.active,a);assert.ok(rollback.data.activated_at>next.data.activated_at);
});
test('offline CAS SQL refuses drift and applies exact source atomically',async t=>{
 const {node}=await setup(t);
 const {mkdtemp,writeFile,readFile,rm}=await import('node:fs/promises');
 const {tmpdir}=await import('node:os');const {join}=await import('node:path');
 const {execFile}=await import('node:child_process');const {promisify}=await import('node:util');const run=promisify(execFile);
 const dir=await mkdtemp(join(tmpdir(),'xrpanel-cas-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const copy=join(dir,'copy.json'),plan=join(dir,'plan.json'),out=join(dir,'apply.sql'),routes=join(dir,'routes.json');await writeFile(routes,'[]',{mode:0o600});
 const rows=(await f.db.prepare('SELECT id,label,inbound,transport,flow,onexray,happ FROM nodes ORDER BY id').all()).results;
 await writeFile(copy,JSON.stringify(rows),{mode:0o600});
 const pre=(await f.admin('models/preflight')).data,revision=pre.nodes.find(n=>n.id===node.id).revision;
 const item={id:node.id,revision,model:{...model,clients:{onexray:{tag:'proxy'},happ:{tag:'proxy'}}},evidence:{id:node.id,revision,inbound:'inside',standard_verified:true,client_verified:true}};
 const planData={version:1,source_revision:pre.source_revision,nodes:[item]};
 for(const denied of [{...item,evidence:undefined},{...item,evidence:{...item.evidence,client_verified:false}},{...item,evidence:{...item.evidence,revision:'stale'}}]){
  await writeFile(plan,JSON.stringify({...planData,nodes:[denied]}),{mode:0o600});
  await assert.rejects(run(process.execPath,['scripts/node-model-apply-sql.mjs','--json',copy,'--route-sets',routes,'--plan',plan,'--output',out]));
 }
 await writeFile(plan,JSON.stringify(planData),{mode:0o600});
 await run(process.execPath,['scripts/node-model-apply-sql.mjs','--json',copy,'--route-sets',routes,'--plan',plan,'--output',out]);
 const sql=await readFile(out,'utf8');
 await f.db.prepare('UPDATE nodes SET label=? WHERE id=?').bind('drifted',node.id).run();
 assert.equal((await f.db.prepare(sql).run()).meta.changes,0);
 await f.db.prepare('UPDATE nodes SET label=? WHERE id=?').bind('legacy',node.id).run();
 const driftRoute=crypto.randomUUID();await f.db.prepare('INSERT INTO route_sets(id,name,rules) VALUES(?,?,?)').bind(driftRoute,'route drift',JSON.stringify({domains:['valid.example'],ips:[],geosite:[],geoip:[]})).run();
 assert.equal((await f.db.prepare(sql).run()).meta.changes,0);
 await f.db.prepare('DELETE FROM route_sets WHERE id=?').bind(driftRoute).run();
 assert.equal((await f.db.prepare(sql).run()).meta.changes,1);
 assert.equal((await f.db.prepare(sql).run()).meta.changes,0);
});

test('immutable GeoData mirror verifies manifest and asset digests without DAT download',async ()=>{
 const {build}=await import('esbuild');
 const bundle=await build({entryPoints:['src/geodata-store.ts'],bundle:true,format:'esm',write:false,platform:'node'});
 const {verifyMirror}=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
 const v='202612301215',origin='https://github.com/ttys83/xrpanel/releases/download/geodata-'+v+'/',api='https://api.github.com/repos/ttys83/xrpanel/releases/tags/geodata-'+v;
 const manifest={version:v,geoip:{url:origin+'geoip.dat',sha256:'a'.repeat(64),categories:['private']},geosite:{url:origin+'geosite.dat',sha256:'b'.repeat(64),categories:['private']}};
 const raw=JSON.stringify(manifest);
 const assets=[{name:'manifest.json',sha256:createHash('sha256').update(raw).digest('hex')},{name:'geoip.dat',sha256:manifest.geoip.sha256},{name:'geosite.dat',sha256:manifest.geosite.sha256}].map(a=>({name:a.name,browser_download_url:origin+a.name,digest:'sha256:'+a.sha256,state:'uploaded'}));
 const release={tag_name:'geodata-'+v,immutable:true,draft:false,prerelease:false,assets};
 const requests=[];
 const fake=(r=release,body=raw)=>async url=>{requests.push(url);assert.ok(url===api||url===origin+'manifest.json','no DAT fetch');return new Response(url===api?JSON.stringify(r):body)};
 assert.deepEqual(await verifyMirror(v,fake()),manifest);
 assert.equal(requests.length,2);
 await assert.rejects(verifyMirror(v,fake({...release,immutable:false})));
 await assert.rejects(verifyMirror(v,fake({...release,assets:assets.slice(0,2)})));
 await assert.rejects(verifyMirror(v,fake(release,raw.replace('private','test'))));
 await assert.rejects(verifyMirror(v,fake({...release,assets:assets.map(a=>a.name==='geoip.dat'?{...a,digest:'sha256:'+'c'.repeat(64)}:a)})));
});
test('daily chart for a recent non-midnight range excludes unrelated hours',async t=>{
 const {node,user}=await setup(t),stream=crypto.randomUUID(),day=86400000;
 const middle=Math.floor(at/day)*day-day,from=middle+12*hour,to=middle+18*hour;
 const values=[[2,1000],[13,13],[15,15],[20,2000]];
 const p=packet(stream,1,values.map(([h,bytes])=>({user_id:user.id,from:middle+h*hour,to:middle+(h+1)*hour,upload:bytes,download:bytes*2,complete:true,reason:null})));
 assert.equal((await upload(node,p)).status,200);
 const data=(await f.admin('users/'+user.id+'/traffic?from='+from+'&to='+to+'&granularity=day')).data;
 assert.equal(data.granularity,'day');
 assert.equal(data.total.upload,28);assert.equal(data.total.download,56);
 assert.equal(data.bucket_from,from);assert.equal(data.bucket_to,to);
 assert.deepEqual(data.series.map(s=>[s.bucket,s.upload]),[[middle,28]]);
});
test('long explicit-only Happ JSON keeps full routing body and compact metadata',async t=>{
 const {node,user}=await setup(t);
 const manual=await f.admin('nodes','POST',{label:'long-routes-node',inbound:'inside',model});assert.equal(manual.status,201);
 const domains=Array.from({length:400},(_,i)=>'long-explicit-rule-'+i+'.example.com');
 const route=await f.admin('routes','POST',{name:'long routes',mode:'exclude',domains,ips:[],geosite:[],geoip:[]});assert.equal(route.status,201);
 const person=(await f.admin('users','POST',{name:'long routes user',enabled:true,expires_at:null,nodes:[manual.data.id],route_set_id:route.data.id})).data;
 const cur=(await state(manual.data)).data.entries[0];await report(manual.data,person,cur.version,'ready');
 const sub=await f.request('/sub/'+person.token+'?format=happ&happ_inbound=socks');
 assert.equal(sub.status,200);assert.ok(sub.headers.get('routing').length<=7500);
 assert.equal(sub.data[0].routing.rules[0].domain.length,400);
});
test('migration preflight stops existing unrepresentable GeoData metadata before apply',async t=>{
 const {node}=await setup(t);
 const geo=JSON.parse(await (await import('node:fs/promises')).readFile('src/geodata.json','utf8'));
 const id=crypto.randomUUID(),rules={domains:[],ips:[],geosite:geo.geosite.categories,geoip:geo.geoip.categories};
 await f.db.prepare('INSERT INTO route_sets(id,name,rules) VALUES(?,?,?)').bind(id,'large historical route',JSON.stringify(rules)).run();
 const pre=(await f.admin('models/preflight')).data;
 assert.ok(pre.route_sets.some(r=>r.id===id&&r.status==='blocked'));
 const row=pre.nodes.find(r=>r.id===node.id),item={id:node.id,revision:row.revision,model:{...model,clients:{onexray:{tag:'proxy'},happ:{tag:'proxy'}}},evidence:{id:node.id,revision:row.revision,inbound:'inside',standard_verified:true,client_verified:true}};
 assert.equal((await f.admin('models/apply','POST',{version:1,source_revision:pre.source_revision,nodes:[item]})).status,409);
});
