import assert from 'node:assert/strict';
import test from 'node:test';
import {fixture,token,digest,descriptor} from './onboarding-fixture.mjs';
import {clientProfile} from '../public/client-model.js';
const pub=Buffer.alloc(32,42).toString('base64url');
const C={tag:'raw',transport:'reality',listen:'203.0.113.18',port:9443,api_ok:true,flows:['xtls-rprx-vision'],snames:['target.example'],short_ids:['ab00000000000000'],public_key:pub,endpoint:'203.0.113.18',external_port:9443};
const desc=(c=[C])=>({...descriptor,candidates:c});
test('unambiguous auto setup is one confirmation; explicit SID normalization, multiple/unknown flows, stale external-client proof',async()=>{
 const f=await fixture();try{await f.migrate('0003_onboarding.sql');
 const make=async c=>{const e=(await f.admin('enrollments','POST',{})).data,k=token(),a=token();assert.equal((await f.pub('claim',{key_hash:digest(k),attempt_hash:digest(a),descriptor:desc(c)},e.secret)).status,200);return {r:'enrollments/'+e.id,k,a};};
 const {r,k}=await make([C]);let v=(await f.admin(r)).data;assert.equal(v.status,'ready');assert.equal(v.client.port,9443);assert.equal(v.client.address,'203.0.113.18');
 assert.equal(v.sources.address,'detected');let approval=await f.admin(r+'/approve','POST',{revision:v.revision});assert.equal(approval.status,200);const id=approval.data.node_id;
 assert.ok((await f.request('/api/v1/agent/state','GET',undefined,k)).data.entries.length===0);
 await f.admin('nodes/'+id+'/client-check','POST',{checked:true});assert.ok((await f.admin('state')).data.nodes.find(n=>n.id===id).client_checked_at);
 const cfg=(await f.admin('nodes/'+id+'/config')).data;cfg.onexray.outbounds[0].settings.vnext[0].port=9446;assert.equal((await f.admin('nodes/'+id+'/config','PATCH',cfg)).status,200);
 assert.equal((await f.admin('state')).data.nodes.find(n=>n.id===id).client_checked_at,null);
 const q=await make([{...C,flows:[],snames:['target.example','other.example'],short_ids:['ab00000000000000','0000000000000000']}]);v=(await f.admin(q.r)).data;assert.equal(v.status,'needs_input');assert.equal(v.client.flow,undefined);assert.equal(v.client.sni,undefined);
 const client={...v.client,flow:'',sni:'other.example',short_id:'ab'};const p=clientProfile(client);
 p.happ.dns={servers:['localhost']};const ready=await f.admin(q.r,'PATCH',{revision:v.revision,client,onexray:p.onexray,happ:p.happ,label:'other node'});assert.equal(ready.status,200);assert.equal(ready.data.native,false);assert.equal(ready.data.status,'ready');
 const tampered=structuredClone(p);tampered.happ.outbounds[0].streamSettings.realitySettings.privateKey='sentinel';
 assert.equal((await f.admin(q.r,'PATCH',{revision:ready.data.revision,...tampered})).status,400);
 }finally{await f.mf.dispose();}
});
test('canonical loopback detection, stale release pairing, uniform throttling, and atomic approve/cancel',async()=>{
 // Start in the final millisecond of a virtual minute. The Worker stays in
 // this bucket even if real D1 calls straddle a wall-clock minute boundary.
 const fixedNow=Math.floor(Date.now()/60000)*60000+59999;
 const f=await fixture({AGENT_RELEASE_VERSION:'1.1.7'},{fixedNow});try{await f.migrate('0003_onboarding.sql');assert.equal((await f.admin('state')).data.agentRelease.ready,false);
 const e=(await f.admin('enrollments','POST',{})).data;
 const k=token(),a=token();const input={key_hash:digest(k),attempt_hash:digest(a),descriptor:desc()};
 for(const endpoint of ['[::1]','[0:0:0:0:0:0:0:1]','[::ffff:127.0.0.1]','127.0.0.1','10.5.0.4']){
  assert.equal((await f.pub('claim',{...input,descriptor:desc([{...C,endpoint}])},e.secret)).status,400);}
 assert.equal((await f.pub('claim',input,e.secret)).status,200);const r='enrollments/'+e.id,v=(await f.admin(r)).data;
 const [x,y]=await Promise.all([f.admin(r+'/approve','POST',{revision:v.revision}),f.admin(r+'/cancel','POST',{})]);assert.deepEqual([x.status,y.status].sort(),[200,409]);
 const result=(await f.admin(r)).data, active=(await f.admin('state')).data.nodes;
 assert.equal(active.length,result.status==='approved'?1:0);
 // Invalid requests (including malformed descriptors) consume the same
 // IP/kind bucket as valid requests, regardless of the invitation.
 const bucket='claim:'+Math.floor(fixedNow/60000)+':';
 const counts=()=>f.db.prepare('SELECT bucket,hits FROM enroll_rate WHERE bucket LIKE ?').bind(bucket+'%').all();
 assert.deepEqual((await counts()).results.map(row=>row.hits),[6]);
 for(let i=0;i<49;i++)assert.equal((await f.pub('claim',input,token())).status,401);
 assert.equal((await f.pub('claim',input,token())).status,429);
 assert.deepEqual((await counts()).results.map(row=>row.hits),[55]);

 }finally{await f.mf.dispose();}
});
