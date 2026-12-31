import test from 'node:test';
import assert from 'node:assert/strict';
import {trafficAmount, contactState, periodBounds} from '../public/ui-format.js';
test('truly measured zero is different from missing and partial data', ()=>{
 assert.equal(trafficAmount(null,'no_data'),'Нет данных');
 assert.equal(trafficAmount(0,'complete'),'0 Б');
 assert.equal(trafficAmount(0,'partial'),'≈ 0 Б');
});
test('contact freshness and local diagnosis can remain independent', ()=>{
 const now=1000000;
 assert.equal(contactState(null,now).kind,'no_data');
 assert.equal(contactState(now-40000,now).kind,'ready');
 assert.equal(contactState(now-100000,now).kind,'pending');
 assert.equal(contactState(now-180001,now).kind,'error');
});
test('calendar periods use UTC and end-exclusive boundaries', ()=>{
 const n=Date.UTC(2026,11,31,11,10);
 assert.deepEqual(periodBounds('yesterday',n),[Date.UTC(2026,11,30),Date.UTC(2026,11,31)]);
 assert.deepEqual(periodBounds('24h',n),[n-86400000,n]);
 assert.deepEqual(periodBounds('month',n),[Date.UTC(2026,11,1),n]);
});

test('safe decimal strings retain huge totals',()=>{assert.equal(trafficAmount('11258999068426240','complete'),'10 ПиБ');});
test('a missing bucket remains a gap and one missing node is partial',async()=>{
 const {chartBuckets}=await import('../public/ui-format.js');
 const rows=[{bucket:0,node_id:'a',upload:0,download:0,status:'complete'},{bucket:7200000,node_id:'a',upload:2,download:3,status:'complete'},{bucket:7200000,node_id:'b',upload:1,download:9,status:'complete'}];
 const r=chartBuckets(rows,0,10800000,'hour',2);
 assert.deepEqual(r.map(x=>x.status),['partial','no_data','complete']);
 assert.equal(r[0].upload,0); assert.equal(r[1].upload,null);assert.equal(r[2].download,12);
});
test('local health never turns green on a failed or missing TLS/profile check',async()=>{
 const {localHealth}=await import('../public/ui-format.js');
 const t=1000000, healthy={checked_at:t,api_ok:1,tls_ok:1,dns_ok:1,local_transport_ok:1,profile_match:1,cert_expires_at:t+3600000};
 assert.deepEqual(localHealth(healthy,t),['Успешна','ready']);
 assert.deepEqual(localHealth({...healthy,tls_ok:0},t),['Ошибка','error']);
 assert.deepEqual(localHealth({...healthy,profile_match:0},t),['Ошибка','error']);
 assert.deepEqual(localHealth({...healthy,cert_expires_at:t-1},t),['Ошибка','error']);
 assert.deepEqual(localHealth({checked_at:t,api_ok:1},t),['API OK · нет данных','pending']);
 assert.deepEqual(localHealth(healthy,t+180000),['Устарела','pending']);
});
test('daily chart uses calendar bucket labels when measured edges are hourly',async()=>{
 const {chartBuckets}=await import('../public/ui-format.js');
 const rows=[{bucket:0,node_id:'a',upload:5,download:6,status:'partial'}];
 const r=chartBuckets(rows,3600000,7200000,'day',1);
 assert.equal(r.length,1);assert.equal(r[0].bucket,0);assert.equal(r[0].upload,5);
});
