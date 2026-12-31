import agentReleaseMetadata from '../agent/release.json';
import { validateAgentRelease } from '../agent/release-meta.js';
import {normalizeNodeModel,generateNodeProfile} from './node-model';
import { type Client, inspectDraft } from '../public/client-model.js';
import { type Env, HttpError, secret, hash, localMode } from './security';
import { bad, record, safeString, descriptor, defaults, draftClient, profiles, fields, sources, type Descriptor } from './enrollment-model';
const ttl=15*60_000, fresh=90_000, recovery=10*60_000, keep=7*86400_000;
const nowSQL="CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)";
const tokenRE=/^[A-Za-z0-9_-]{43}$/;
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
type Row={id:string;status:string;expires_at:number;issued_at:number;mode:string;label:string;revision:number;proposed_id:string;key_hash:string|null;attempt_hash:string|null;descriptor:string|null;probe_at:number|null;tag:string;client:string;sources:string;onexray:string|null;happ:string|null;node_id:string|null;approved_at:number|null;recover_until:number|null;connected_at:number|null};
const select='SELECT n.*,i.expires_at,i.issued_at FROM node_enrollments n JOIN node_invitations i ON i.id=n.id ';
const sql=(env:Env,s:string,...args:unknown[])=>env.DB.prepare(s).bind(...args);
const denied=():never=>{throw new HttpError(401,'enrollment_unauthorized');};
const stopped=():never=>{throw new HttpError(409,'enrollment_closed');};
const stale=():never=>{throw new HttpError(409,'stale_version');};
const expected=(n:unknown)=>Number.isSafeInteger(n)&&Number(n)>0?Number(n):bad();
const bearer=(a:string|null)=>{const t=/^Bearer ([\w-]{43})$/.exec(a??'');return t?t[1]:denied();};
const shapeLabel=(v:unknown)=>safeString(v,60,true);
const terminal=(s:string)=>['approved','connected','expired','cancelled'].includes(s);
async function get(env:Env,id:string){
 const row=await sql(env,select+'WHERE n.id=?',id).first<Row>();
 if(!row)throw new HttpError(404,'enrollment_missing');return row;
}
function state(r:Row,now=Date.now()){
 const d:Descriptor|null=r.descriptor?JSON.parse(r.descriptor):null;
 const tag=r.tag || (d?.candidates.length===1?d.candidates[0].tag:'');
 const c=d?.candidates.find(c=>c.tag===tag);
 const automatic:Partial<Client>=defaults(c);
 const client:Partial<Client>={...automatic,...JSON.parse(r.client)};
 const provenance:Record<string,string>={...Object.fromEntries(Object.keys(automatic).map(k=>[k,'detected'])),...JSON.parse(r.sources)};
 const p=profiles(client,c,r.onexray&&r.happ?{onexray:JSON.parse(r.onexray),happ:JSON.parse(r.happ)}:undefined);
 const label=r.label || d?.hostname.slice(0,60) || '';
 const recent=r.probe_at!==null && now-r.probe_at<fresh;
 const problem= !d?'waiting_agent':d.issue&&d.issue!=='flow_unknown'?d.issue:!d.service_ok||!d.api_ok?d.issue||'api_unavailable':!c?'choose_inbound':!c.api_ok?'probe_failed':!recent?'probe_stale':!label?'missing_label':p.problem||(!p.model?'unsupported_node_model':'');
 let status=r.status;
 if(!terminal(status)&&r.expires_at<=now)status='expired';
 else if(status==='pending')status=problem?'needs_input':'ready';
 return {public:{id:r.id,status,mode:r.mode,label,tag,revision:r.revision,expires_at:r.expires_at,issued_at:r.issued_at,probe_at:r.probe_at,
   descriptor:d,client,sources:provenance,problem:terminal(status)?'':problem,node_id:r.node_id,native:p.native??false,
   ...(p.one?{onexray:JSON.parse(p.one),happ:JSON.parse(p.happ!)}:{})},p};
}
export function releaseInfo(env:Env,url:URL){
 const candidate=validateAgentRelease(agentReleaseMetadata);
 if(!candidate)return {ready:false,version:'',tag:''};
 const release=env.AGENT_RELEASE_VERSION==='1.2.1'?{version:'1.2.1',tag:'v1.2.1',legacy:true}:candidate;
 const {version,tag}=release;
 const capabilities={deploy_vps:!release.legacy,stats:!release.legacy};
 const unavailable={ready:false,version,tag,capabilities};
 const pin=env.AGENT_INSTALLER_SHA256; if(env.AGENT_RELEASE_VERSION!==version||typeof pin!=='string'||pin.length!==64||!/^[a-f0-9]{64}$/.test(pin)||(release.legacy&&pin!=='7749228923d72c06aa5b8d596665e36477090faf23dc1c64899c819e8ef3f8bf'))return unavailable;
 const origin=localMode(url,env)?url.origin:'https://'+env.PUBLIC_HOST;
 if(origin.trim()!==origin||!/^https?:\/\/(?:[a-z0-9.-]+|\[::1\])(?::\d+)?$/i.test(origin))return unavailable;
 const asset='https://github.com/ttys83/xrpanel/releases/download/'+tag+'/install-agent.sh';
 // The same root-owned temporary copy is verified and executed; sudo never reopens a user-writable file.
 const fixed='set -eu; umask 077; d=$(mktemp -d /var/tmp/xrpanel-bootstrap.XXXXXXXX); trap \'rm -rf -- "$d"\' EXIT; curl --proto "=https" --proto-redir "=https" -fsSL '+asset+' -o "$d/install-agent.sh"; (cd "$d" && printf "%s  install-agent.sh\\n" '+pin+' | sha256sum -c -); sh "$d/install-agent.sh" "$@"';
 const quoted="'"+fixed.replaceAll("'","'\\''")+"'";
 const command='xrpanel_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo -- "$@"; fi; }; xrpanel_root sh -c '+quoted+' xrpanel-bootstrap --panel '+origin;

 return {ready:true,version,tag,command,capabilities};
}
export async function listEnrollments(env:Env) {
 const all=await sql(env,select+"WHERE n.status NOT IN ('connected','cancelled') AND (i.expires_at>? OR n.status='approved') ORDER BY i.issued_at DESC LIMIT 100",Date.now()-86400_000).all<Row>();
 return all.results.map(r=>{const s=state(r).public;return {id:s.id,label:s.label,tag:s.tag,status:s.status,expires_at:s.expires_at,node_id:s.node_id};});
}
export async function createEnrollment(env:Env,actor:string,input:Record<string,unknown>){
 record(input,['label','mode']); const label=shapeLabel(input.label??''),mode=input.mode??'auto';if(mode!=='auto'&&mode!=='vless')return bad();
 if(label && await sql(env,'SELECT 1 FROM nodes WHERE label=?',label).first())throw new HttpError(409,'node_exists');
 const id=crypto.randomUUID(),s=secret(),now=Date.now();
 await env.DB.batch([sql(env,'INSERT INTO node_invitations (id,token_hash,issued_at,expires_at,actor) VALUES (?,?,?,?,?)',id,await hash(s),now,now+ttl,actor),
  sql(env,"INSERT INTO node_enrollments(id,status,mode,label,proposed_id) VALUES (?,'issued',?,?,?)",id,mode,label,crypto.randomUUID()),
  sql(env,"INSERT INTO audit(at,actor,action,target) VALUES (?,?, 'enrollment.issued',?)",now,actor,id)]);
 return {...state(await get(env,id)).public,secret:s};
}
export async function adminEnrollment(env:Env,id:string){return state(await get(env,id)).public;}
export async function patchEnrollment(env:Env,id:string,input:Record<string,unknown>){
 record(input,['revision','tag','label','client','source','sources']);const rev=expected(input.revision),r=await get(env,id),view=state(r).public;
 if(terminal(view.status))return stopped();if(rev!==r.revision)return stale();
 const label=input.label===undefined?r.label:shapeLabel(input.label),tag=input.tag===undefined?r.tag:safeString(input.tag,100,true);
 if(label&&await sql(env,'SELECT 1 FROM nodes WHERE label=?',label).first())throw new HttpError(409,'node_exists');
 if(tag&&!view.descriptor?.candidates.some(c=>c.tag===tag))return bad();
 const changedTag=tag!==r.tag && tag!==view.tag;
 let client=changedTag?{}:JSON.parse(r.client) as Partial<Client>;
 let provenance:Record<string,string>=changedTag?{}:JSON.parse(r.sources);
 let one=changedTag?null:r.onexray,happ=changedTag?null:r.happ;
 const c=view.descriptor?.candidates.find(c=>c.tag===(tag||view.tag));
 if(input.source!==undefined && !sources.includes(String(input.source)))return bad();
 if(input.sources!==undefined){const inSources=record(input.sources,fields);if(Object.values(inSources).some(v=>typeof v!=='string'||!sources.includes(v)))return bad();}
 if(input.client!==undefined){
  client=draftClient(input.client,c?.transport);provenance=Object.fromEntries(Object.keys(client).map(k=>[k,(input.sources as Record<string,string>|undefined)?.[k]??String(input.source??'manual')]));
  const found:Record<string,unknown>=defaults(c);
  for(const [k,v] of Object.entries(provenance))if(v==='detected'&&JSON.stringify(found[k])!==JSON.stringify((client as Record<string,unknown>)[k]))provenance[k]='manual';
  one=happ=null;
 }
 if((input.onexray===undefined)!==(input.happ===undefined))return bad();
 if(input.onexray!==undefined){
  let parsed:Client;try{parsed=inspectDraft(input.onexray);inspectDraft(input.happ);}catch{return bad();}
  if(input.client!==undefined && JSON.stringify(parsed)!==JSON.stringify({...defaults(c),...client}) && !profiles(client,c,{onexray:input.onexray,happ:input.happ}).one)return bad();
  client=parsed;provenance=Object.fromEntries(Object.keys(client).map(k=>[k,'manual']));
  one=JSON.stringify(input.onexray);happ=JSON.stringify(input.happ);
 }
 const draft={...defaults(c),...client};
 const check=profiles(draft,c,one&&happ?{onexray:JSON.parse(one),happ:JSON.parse(happ)}:undefined);
 if(check.problem && check.problem!=='missing_fields')throw new HttpError(400,check.problem);
 const result=await sql(env,"UPDATE node_enrollments SET label=?,tag=?,client=?,sources=?,onexray=?,happ=?,revision=revision+1 WHERE id=? AND revision=? AND status IN ('issued','pending') AND EXISTS(SELECT 1 FROM node_invitations i WHERE i.id=? AND expires_at>"+nowSQL+")",
  label,tag,JSON.stringify(client),JSON.stringify(provenance),one,happ,id,rev,id).run();
 if(!result.meta.changes)return stale();return state(await get(env,id)).public;
}
export async function approveEnrollment(env:Env,actor:string,id:string,input:Record<string,unknown>){
 record(input,['revision']);const rev=expected(input.revision),r=await get(env,id);const {public:view,p}=state(r);
 if(['approved','connected'].includes(view.status))return view;
 if(rev!==r.revision)return stale();
 if(view.status!=='ready'||!p.one||!p.happ||!r.key_hash)throw new HttpError(409,'enrollment_not_ready');
 if(!p.model)throw new HttpError(409,'unsupported_node_model');
 const model=p.model;
 const one=JSON.stringify(generateNodeProfile(model,'onexray','{{UUID}}',view.label)),happ=JSON.stringify(generateNodeProfile(model,'happ','{{UUID}}',view.label));
 const guard="n.id=? AND n.revision=? AND n.status='pending' AND n.descriptor=? AND n.probe_at>"+nowSQL+"-? AND i.expires_at>"+nowSQL;
 const args=[id,rev,r.descriptor,fresh];const when=Date.now();
 const changed=await env.DB.batch([
  sql(env,'INSERT INTO nodes(id,label,inbound,transport,flow,onexray,happ,key_hash,model) SELECT n.proposed_id,?,?,?,?,?,?,n.key_hash,? FROM node_enrollments n JOIN node_invitations i ON i.id=n.id WHERE '+guard+' ON CONFLICT DO NOTHING',view.label,view.tag,'xhttp','',one,happ,JSON.stringify(model),...args),
  sql(env,"INSERT INTO audit(at,actor,action,target) SELECT ?,?,'enrollment.approved',n.id FROM node_enrollments n JOIN node_invitations i ON i.id=n.id JOIN nodes s ON s.id=n.proposed_id AND s.key_hash=n.key_hash WHERE n.id=? AND n.revision=? AND n.status='pending'",when,actor,id,rev),
  sql(env,"UPDATE node_enrollments AS n SET status='approved',node_id=proposed_id,label=?,tag=?,approved_at=?,recover_until=?,revision=revision+1 WHERE id=? AND revision=? AND status='pending' AND EXISTS(SELECT 1 FROM nodes s WHERE s.id=n.proposed_id AND s.key_hash=n.key_hash)",view.label,view.tag,when,when+recovery,id,rev),
 ]);
 const next=state(await get(env,id)).public;
 if(['approved','connected'].includes(next.status))return next;
 if(!changed[0].meta.changes && await sql(env,'SELECT 1 FROM nodes WHERE label=?',view.label).first())throw new HttpError(409,'node_exists');
 throw new HttpError(409,'enrollment_not_ready');
}
export async function cancelEnrollment(env:Env,actor:string,id:string){
 const r=await get(env,id);if(r.status==='cancelled')return state(r).public;
 if(terminal(state(r).public.status))return stopped();
 const t=Date.now();const [a]=await env.DB.batch([
  sql(env,"INSERT INTO audit(at,actor,action,target) SELECT ?,?,'enrollment.cancelled',n.id FROM node_enrollments n JOIN node_invitations i ON i.id=n.id WHERE n.id=? AND status IN ('issued','pending') AND i.expires_at>"+nowSQL,t,actor,id),
  sql(env,"UPDATE node_enrollments SET status='cancelled',revision=revision+1 WHERE id=? AND status IN ('issued','pending') AND EXISTS(SELECT 1 FROM node_invitations WHERE id=? AND expires_at>"+nowSQL+")",id,id),
 ]);
 if(!a.meta.changes)return stopped();return state(await get(env,id)).public;
}
function agentView(r:Row){const result=state(r).public;const base={id:r.id,status:result.status,expires_at:r.expires_at};return r.node_id?{...base,node_id:r.node_id,inbound:result.tag,flow:result.client.flow}:base;}
export async function enrollPublic(env:Env,action:string,request:Request,input:Record<string,unknown>){
 const supplied=await hash(bearer(request.headers.get('Authorization')));
 if(action==='claim'){
  record(input,['key_hash','attempt_hash','descriptor']);const k=input.key_hash,a=input.attempt_hash;
  if(typeof k!=='string'||typeof a!=='string'||!tokenRE.test(a)||!tokenRE.test(k)||k===a||a===supplied||k===supplied)return bad();
  const desc=JSON.stringify(descriptor(input.descriptor));
  const result=await env.DB.batch([
   sql(env,"UPDATE node_enrollments SET status='pending',key_hash=?,attempt_hash=?,descriptor=?,probe_at="+nowSQL+",revision=revision+1 WHERE status='issued' AND id=(SELECT id FROM node_invitations WHERE token_hash=? AND expires_at>"+nowSQL+") AND NOT EXISTS(SELECT 1 FROM node_enrollments WHERE attempt_hash=?)",k,a,desc,supplied,a),
   sql(env,select+"WHERE i.token_hash=? AND n.attempt_hash=? AND n.key_hash=? AND ((i.expires_at>"+nowSQL+" AND n.status='pending') OR (n.status IN ('approved','connected') AND n.recover_until>"+nowSQL+"))",supplied,a,k),
  ]);
  const row=result[1].results[0] as unknown as Row|undefined;if(!row)return denied();return agentView(row);
 }
 record(input,['id','descriptor']);if(typeof input.id!=='string'||!uuid.test(input.id))return denied();
 // Authenticate before parsing a submitted (bounded) diagnostic payload.
 const r=await sql(env,select+'WHERE n.id=? AND n.attempt_hash=?',input.id,supplied).first<Row>();
 if(!r)return denied();if(r.node_id&&(!r.recover_until||r.recover_until<=Date.now()))return denied();
 if(input.descriptor!==undefined && r.status==='pending' && r.expires_at>Date.now()){
  const d=JSON.stringify(descriptor(input.descriptor));
  await sql(env,"UPDATE node_enrollments SET revision=revision+CASE WHEN descriptor<>? THEN 1 ELSE 0 END,descriptor=?,probe_at="+nowSQL+" WHERE id=? AND attempt_hash=? AND status='pending' AND EXISTS(SELECT 1 FROM node_invitations WHERE id=? AND expires_at>"+nowSQL+")",d,d,r.id,supplied,r.id).run();
 }
 return agentView(await get(env,r.id));
}
export async function throttle(env:Env,request:Request,kind:string){
 const timestamp=Date.now(),window=Math.floor(timestamp/60000);
 const ip=request.headers.get('CF-Connecting-IP')??'local';
 const bucket=kind+':'+window+':'+await hash(ip);const cap=kind==='claim'?55:600;
 const r=await sql(env,'INSERT INTO enroll_rate(bucket,until_at,hits) VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET hits=hits+1 WHERE hits<? RETURNING hits',bucket,(window+2)*60000,cap).first();
 if(!r)throw new HttpError(429,'enrollment_rate_limited');
}
export async function cleanup(env:Env){
 const t=Date.now();await env.DB.batch([sql(env,'DELETE FROM enroll_rate WHERE until_at<=?',t),
  sql(env,"UPDATE node_enrollments SET attempt_hash=NULL WHERE status IN ('approved','connected') AND recover_until<=? AND attempt_hash IS NOT NULL",t),
  sql(env,'DELETE FROM node_invitations WHERE expires_at<? AND id IN (SELECT id FROM node_enrollments WHERE status IN (\'issued\',\'pending\',\'connected\',\'cancelled\'))',t-keep),
  sql(env,"UPDATE node_enrollments SET descriptor=NULL,client='{}',sources='{}',onexray=NULL,happ=NULL WHERE status='approved' AND approved_at<? AND descriptor IS NOT NULL",t-keep)]);
}
export async function checkClient(env:Env,id:string,actor:string,input:Record<string,unknown>){
 record(input,['checked']);if(typeof input.checked!=='boolean')return bad();
 const [r]=await env.DB.batch([sql(env,'INSERT INTO node_health(node_id,client_checked_at) SELECT id,? FROM nodes WHERE id=? ON CONFLICT(node_id) DO UPDATE SET client_checked_at=excluded.client_checked_at',input.checked?Date.now():null,id),
  sql(env,"INSERT INTO audit(at,actor,action,target) SELECT ?,?, ?,id FROM nodes WHERE id=?",Date.now(),actor,input.checked?'node.client_checked':'node.client_unchecked',id)]);
 if(!r.meta.changes)throw new HttpError(404,'node_missing');return {id,checked:input.checked};
}
