import { hash, HttpError, type Env } from './security';
import { uuidPattern } from './config';
const sql=(e:Env,s:string,...a:unknown[])=>e.DB.prepare(s).bind(...a);
const HOUR=3600000,DAY=24*HOUR,RETENTION=90*DAY;
const invalid=()=>new HttpError(400,'invalid_traffic');
const integer=(v:unknown,min:number,max:number)=>{if(!Number.isSafeInteger(v)||Number(v)<min||Number(v)>max)throw invalid();return Number(v)};
const object=(v:unknown,keys:string[])=>{if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!keys.includes(k)))throw invalid();return v as Record<string,unknown>};
const uuid=(x:unknown)=>{if(typeof x!=='string'||!uuidPattern.test(x))throw invalid();return x};
const bearer=async (authorization:string|null)=>{const m=/^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization??'');if(!m)throw new HttpError(401,'agent_unauthorized');return hash(m[1]);};
const hexHash=async (payload:string)=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(payload))),x=>x.toString(16).padStart(2,'0')).join('');
type Sample={user_id:string,from:number,to:number,upload:number,download:number,complete:boolean,reason:string|null};
const agg=(table:string,withBucket:boolean)=>'INSERT INTO '+table+'(user_id,node_id,'+(withBucket?'bucket,':'')+'upload,download,covered,partial) SELECT ?,?,'+(withBucket?'?,':'')+'?,?,?,? WHERE '+receiptGuard+' ON CONFLICT DO UPDATE SET upload=upload+excluded.upload,download=download+excluded.download,covered=covered+excluded.covered,partial=max(partial,excluded.partial)';
const receiptGuard='EXISTS(SELECT 1 FROM traffic_receipts WHERE node_id=? AND stream_id=? AND seq=? AND nonce=?)';
const ctlAuth="EXISTS(SELECT 1 FROM nodes WHERE id=? AND key_hash=? AND lifecycle<>'retired')";
const drainAuth='EXISTS(SELECT 1 FROM traffic_drains WHERE node_id=? AND token_hash=? AND stream_id=? AND max_seq>=?)';

function parseSample(v:unknown,now:number):Sample{
 const x=object(v,['user_id','from','to','upload','download','complete','reason']);
 const from=integer(x.from,0,now+300000),to=integer(x.to,1,now+300000);
 if(to<=from||typeof x.complete!=='boolean'||(x.complete&&Math.floor(from/HOUR)!==Math.floor((to-1)/HOUR)))throw invalid();
 const reason=x.reason??null;
 if(reason!==null&&(typeof reason!=='string'||!/^[a-z0-9_]{1,64}$/.test(reason)))throw invalid();
 return {user_id:uuid(x.user_id),from,to,upload:integer(x.upload,0,Number.MAX_SAFE_INTEGER),download:integer(x.download,0,Number.MAX_SAFE_INTEGER),complete:x.complete,reason};
}
export async function ingestTraffic(e:Env,authorization:string|null,input:unknown){
 const k=await bearer(authorization),x=object(input,['stream_id','seq','digest','payload']);
 const stream=uuid(x.stream_id),seq=integer(x.seq,1,Number.MAX_SAFE_INTEGER),now=Date.now();
 if(typeof x.digest!=='string'||!/^[a-f0-9]{64}$/.test(x.digest)||typeof x.payload!=='string'||x.payload.length>100*1024||await hexHash(x.payload)!==x.digest)throw invalid();
 let data:Record<string,unknown>;
 try{data=object(JSON.parse(x.payload),['samples'])}catch{throw invalid()}
 if(!Array.isArray(data.samples)||!data.samples.length||data.samples.length>25)throw invalid();
 const samples=data.samples.map(v=>parseSample(v,now));
 const identity=await sql(e,"SELECT id,NULL AS retired_at FROM nodes WHERE key_hash=? AND lifecycle<>'retired' UNION ALL SELECT d.node_id AS id,n.retired_at FROM traffic_drains d JOIN nodes n ON n.id=d.node_id WHERE d.token_hash=? AND d.stream_id=? AND d.max_seq>=?",k,k,stream,seq).first<{id:string,retired_at:number|null}>();
 if(!identity)throw new HttpError(401,'agent_unauthorized');
 if(identity.retired_at!==null&&samples.some(s=>s.to>identity.retired_at!+300000))throw new HttpError(403,'traffic_after_retirement');
 const id=identity.id,auth="("+ctlAuth+" OR "+drainAuth+")",authArgs=[id,k,id,k,stream,seq];
 const ids=[...new Set(samples.map(s=>s.user_id))];
 const membership="NOT EXISTS(SELECT 1 FROM json_each(?) j WHERE NOT EXISTS(SELECT 1 FROM assignments a WHERE a.user_id=j.value AND a.node_id=?))";
 const nonce=crypto.randomUUID(), guard=[id,stream,seq,nonce];
 const arrivalDay=Math.floor(now/DAY)*DAY;
 // Conservative accounting: each hour row also writes expiry index; day and
 // total rows plus receipt and budget. This reserves room for control traffic.
 const configured=Number(e.TRAFFIC_DAILY_WRITE_BUDGET??'30000');
 const budget=Number.isSafeInteger(configured)&&configured>=1000&&configured<=100000000?configured:30000;
 const charge=samples.length*5+2;
 const budgetGuard='coalesce((SELECT spent FROM traffic_budget WHERE day=?),0)+?<=?';
 const statements=[
  sql(e,"INSERT INTO traffic_receipts(node_id,stream_id,seq,digest,nonce) SELECT ?,?,?,?,? WHERE "+auth+" AND "+membership+" AND "+budgetGuard+" ON CONFLICT DO NOTHING",id,stream,seq,x.digest,nonce,...authArgs,JSON.stringify(ids),id,arrivalDay,charge,budget),
  sql(e,"INSERT INTO traffic_budget(day,spent) SELECT ?,? WHERE "+receiptGuard+" ON CONFLICT(day) DO UPDATE SET spent=spent+excluded.spent",arrivalDay,charge,...guard),
 ];
 // One locally aggregated sample per user/hour per batch; combine repeated
 // fragments in SQL while preserving incomplete flags and actual measured bytes.
 const cutoff=Math.floor((now-RETENTION)/HOUR)*HOUR;
 for(const s of samples){
  const h=Math.floor((s.to-1)/HOUR)*HOUR,d=Math.floor(h/DAY)*DAY;
  const coverage=s.complete?Math.min(s.to-s.from,HOUR):Math.max(0,Math.min(s.to-s.from,HOUR));
  const values=[s.upload,s.download,coverage,s.complete?0:1];
  if(h>=cutoff)statements.push(sql(e,agg('traffic_hour',true),s.user_id,id,h,...values,...guard));
  statements.push(sql(e,agg('traffic_day',true),s.user_id,id,d,...values,...guard),sql(e,agg('traffic_total',false),s.user_id,id,...values,...guard));
 }
 const result=await e.DB.batch([...statements,
  sql(e,'SELECT digest FROM traffic_receipts WHERE node_id=? AND stream_id=? AND seq=? AND '+auth,id,stream,seq,...authArgs),
 ]);
 const receipt=result[result.length-1].results[0] as {digest:string}|undefined;
 if(!receipt) {
  const valid=await sql(e,'SELECT 1 WHERE '+auth,...authArgs).first();
  if(!valid)throw new HttpError(401,'agent_unauthorized');
  if(!await sql(e,'SELECT 1 WHERE '+membership,JSON.stringify(ids),id).first())throw new HttpError(403,'traffic_assignment_forbidden');
  throw new HttpError(429,'traffic_budget_exhausted');
 }
 if(receipt.digest!==x.digest)throw new HttpError(409,'traffic_packet_conflict');
 return {stream_id:stream,seq,digest:receipt.digest};
}
export async function registerDrain(e:Env,authorization:string|null,input:unknown){
 const k=await bearer(authorization),x=object(input,['stream_id','seq','token_hash']);
 const stream=uuid(x.stream_id),seq=integer(x.seq,0,Number.MAX_SAFE_INTEGER),tokenHash=x.token_hash;
 if(typeof tokenHash!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(tokenHash)||tokenHash===k)throw invalid();
 const id=(await sql(e,"SELECT id FROM nodes WHERE key_hash=? AND lifecycle='retiring' UNION ALL SELECT node_id AS id FROM traffic_drains WHERE old_key_hash=? AND (stream_id IS NULL OR stream_id=?) AND (token_hash IS NULL OR max_seq=?)",k,k,stream,seq).first<{id:string}>())?.id;
 if(!id)throw new HttpError(401,'agent_unauthorized');
 const r=await e.DB.batch([
  sql(e,"INSERT INTO traffic_drains(node_id,old_key_hash,stream_id,token_hash,max_seq,created_at) SELECT id,key_hash,?,?,?,? FROM nodes WHERE id=? AND key_hash=? AND lifecycle='retiring' ON CONFLICT(node_id) DO NOTHING",stream,tokenHash,seq,Date.now(),id,k),
  sql(e,"UPDATE traffic_drains SET token_hash=?,max_seq=?,stream_id=? WHERE node_id=? AND old_key_hash=? AND (stream_id IS NULL OR stream_id=?) AND token_hash IS NULL",tokenHash,seq,stream,id,k,stream),
  sql(e,"SELECT token_hash,max_seq FROM traffic_drains WHERE node_id=? AND old_key_hash=? AND stream_id=?",id,k,stream)
 ]);
 const row=r[2].results[0] as {token_hash:string,max_seq:number}|undefined;
 if(!row||row.token_hash!==tokenHash||row.max_seq!==seq)throw new HttpError(409,'traffic_drain_conflict');
 return {stream_id:stream,seq};
}
type Row={node_id?:string;bucket?:number;upload:number|string|null;download:number|string|null;covered:number;partial:number};
function amount(v:bigint){return v<=BigInt(Number.MAX_SAFE_INTEGER)?Number(v):v.toString()}
function summary(rows:Row[],expected?:number){
 if(!rows.length)return {upload:null,download:null,status:'no_data'};
 const up=rows.reduce((n,r)=>n+BigInt(r.upload??0),0n),down=rows.reduce((n,r)=>n+BigInt(r.download??0),0n);
 const isPartial=rows.some(r=>r.partial)|| (expected!==undefined&&rows.reduce((n,r)=>n+Number(r.covered),0)<expected);
 return {upload:amount(up),download:amount(down),status:isPartial?'partial':'complete'};
}
const selectable='CAST(upload AS TEXT) AS upload,CAST(download AS TEXT) AS download,covered,partial';
export async function userTraffic(e:Env,id:string,u:URL){
 const now=Date.now(),from=integer(Number(u.searchParams.get('from')),0,now),to=integer(Number(u.searchParams.get('to')),1,now+DAY);
 if(to<=from||!u.searchParams.has('from')||!u.searchParams.has('to'))throw invalid();
 const node=u.searchParams.get('node_id');if(node&&!uuidPattern.test(node))throw invalid();
 const requested=u.searchParams.get('granularity')??'day';if(!['hour','day'].includes(requested))throw invalid();
 const cutoff=Math.floor((now-RETENTION)/HOUR)*HOUR;
 const granularity=requested==='hour'&&from>=cutoff?'hour':'day';
 const chartUnit=granularity==='hour'?HOUR:DAY;
 // Hourly rows describe only complete retained measurement buckets. Daily
 // charts still use hour edge buckets when available, never count unrelated
 // hours of a UTC day just because the chart displays a daily label.
 const leftUnit=from>=cutoff?HOUR:DAY;
 const rightUnit=from>=cutoff||Math.floor((to-1)/DAY)*DAY>=cutoff?HOUR:DAY;
 const lower=Math.floor(from/leftUnit)*leftUnit,upper=Math.ceil(to/rightUnit)*rightUnit;
 if((Math.ceil(upper/chartUnit)*chartUnit-Math.floor(lower/chartUnit)*chartUnit)/chartUnit>3660)throw new HttpError(400,'traffic_period_too_large');
 if(!await sql(e,'SELECT 1 FROM users WHERE id=?',id).first())throw new HttpError(404,'user_missing');
 const predicate='user_id=?'+(node?' AND node_id=?':''),args=[id,...(node?[node]:[])];
 const segments:Array<{table:'hour'|'day',from:number,to:number}>=[];
 const seg=(table:'hour'|'day',a:number,b:number)=>{if(b>a)segments.push({table,from:a,to:b});};
 if(granularity==='hour')seg('hour',lower,upper);
 else{
  const firstFull=Math.ceil(lower/DAY)*DAY,lastFull=Math.floor(upper/DAY)*DAY;
  if(firstFull>lastFull)seg('hour',lower,upper);
  else{seg('hour',lower,firstFull);seg('day',firstFull,lastFull);seg('hour',lastFull,upper);}
 }
 const result=await e.DB.batch([
  ...segments.map(({table,from:lo,to:hi})=>sql(e,'SELECT node_id,bucket,'+selectable+' FROM traffic_'+table+' WHERE '+predicate+' AND bucket>=? AND bucket<? ORDER BY bucket,node_id',...args,lo,hi)),
  sql(e,'SELECT node_id,'+selectable+' FROM traffic_total WHERE '+predicate,...args),
  sql(e,'SELECT n.id,n.label,n.lifecycle FROM assignments a JOIN nodes n ON n.id=a.node_id WHERE a.user_id=?'+(node?' AND a.node_id=?':''),...args)
 ]);
 const pr=result.slice(0,segments.length).flatMap(r=>r.results) as Row[];
 const lr=result[segments.length].results as Row[],nodeRows=result[segments.length+1];
 // Combine retained hour fragments into the requested UTC day labels.
 const grouped=new Map<string,Row[]>();
 for(const r of pr){const bucket=Math.floor(Number(r.bucket)/chartUnit)*chartUnit,key=bucket+':'+r.node_id;const group=grouped.get(key)??[];group.push(r);grouped.set(key,group);}
 const series=[...grouped.values()].map(group=>{
  const bucket=Math.floor(Number(group[0].bucket)/chartUnit)*chartUnit;
  const extent=Math.max(0,Math.min(bucket+chartUnit,to)-Math.max(bucket,from));
  const value=summary(group,extent);
  if(value.status==='complete'&&((lower!==from&&lower>=bucket&&lower<bucket+chartUnit)||(upper!==to&&upper>bucket&&upper<=bucket+chartUnit)))value.status='partial';
  return {bucket,node_id:group[0].node_id,...value};
 }).sort((a,b)=>a.bucket-b.bucket||String(a.node_id).localeCompare(String(b.node_id)));
 const expected=to-from;
 const nodes=(nodeRows.results as Array<{id:string,label:string,lifecycle:string}>).map(n=>{const total=summary(pr.filter(r=>r.node_id===n.id),expected);return {id:n.id,node_id:n.id,label:n.label,lifecycle:n.lifecycle,...total,total,lifetime:summary(lr.filter(r=>r.node_id===n.id))}});
 const total=summary(pr,expected*Math.max(1,nodes.length));
 // Non-aligned calendar boundaries cannot be reconstructed at sub-bucket
 // precision. Return bucket extent explicitly rather than invent fractions.
 if(total.status==='complete'&&(from!==lower||to!==upper||nodes.some(n=>n.status!=='complete')))total.status='partial';
 const life=summary(lr);if(life.status==='complete'&&nodes.some(n=>n.lifetime.status!=='complete'))life.status='partial';
 return {from,to,bucket_from:lower,bucket_to:upper,granularity,timezone:'UTC',total,lifetime:life,nodes,series};
}
export async function cleanupTraffic(e:Env){
 const now=Date.now(),end=Math.floor(now/HOUR)*HOUR,cutoff=Math.floor((now-RETENTION)/HOUR)*HOUR,from=end-30*DAY;
 const firstFull=Math.ceil(from/DAY)*DAY,lastFull=Math.floor(end/DAY)*DAY;
 // For a 720-hour rolling window, query full UTC days plus the bounded
 // 0..23h edge buckets. Do not scan 720 individual hours per user per poll.
 await e.DB.batch([
  sql(e,'DELETE FROM traffic_hour WHERE (user_id,bucket,node_id) IN (SELECT user_id,bucket,node_id FROM traffic_hour WHERE bucket<? LIMIT 1000)',cutoff),
  sql(e,'DELETE FROM traffic_budget WHERE day<?',Math.floor(now/DAY)*DAY-2*DAY),
  sql(e,"INSERT INTO traffic_summary(user_id,upload,download,covered,partial,as_of) SELECT user_id,sum(upload),sum(download),sum(covered),max(partial),? FROM (SELECT user_id,upload,download,covered,partial FROM traffic_hour WHERE bucket>=? AND bucket<? UNION ALL SELECT user_id,upload,download,covered,partial FROM traffic_day WHERE bucket>=? AND bucket<? UNION ALL SELECT user_id,upload,download,covered,partial FROM traffic_hour WHERE bucket>=? AND bucket<?) GROUP BY user_id ON CONFLICT(user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download,covered=excluded.covered,partial=excluded.partial,as_of=excluded.as_of",end,from,firstFull,firstFull,lastFull,lastFull,end),
  sql(e,'DELETE FROM traffic_summary WHERE as_of<?',end),
 ]);
}
