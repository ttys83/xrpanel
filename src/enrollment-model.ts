import { hostname, inspectDraft, keys, normalizeClient, uuidLike, clientProfile, type Client } from '../public/client-model.js';
import { templates } from './config';
import { happVlessLink } from './happ';
import { HttpError } from './security';
export const issues=['','service_missing','ambiguous_service','xray_missing','unsupported_version','config_unknown','api_unavailable','api_public','no_inbound','probe_failed','flow_unknown'];
export const fields=['transport','address','port','sni','flow','public_key','short_id','spider_x','path','host','mode','alpn','fingerprint','extra'];
export const sources=['vless','manual','detected'];
export const bad=():never=>{throw new HttpError(400,'invalid_enrollment');};
export function record(o:unknown,k:string[]){try{return keys(o,k);}catch{return bad();}}
export function safeString(v:unknown,max:number,empty=false):string {
 if(typeof v!=='string'||(!empty&&!v.trim())||v!==v.trim()||v.length>max||/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(v)||uuidLike.test(v)||/vless:\/\//i.test(v))return bad();return v;
}
const safeBool=(v:unknown)=>typeof v==='boolean'?v:bad();
const safeVersion=(v:unknown)=>typeof v==='string' && /^(?:|unknown|v?\d{1,4}(?:\.\d{1,4}){1,3}(?:[-+][\w.-]{1,24})?)$/.test(v)?v:bad();
export const safeIssue=(v:unknown)=> typeof v==='string'&&issues.includes(v)?v:bad();
const number=(v:unknown,min:number,max:number)=>Number.isInteger(v)&&Number(v)>=min&&Number(v)<=max?Number(v):bad();
const array=(v:unknown,max:number,fn:(v:unknown)=>string)=>{if(!Array.isArray(v)||v.length>max)return bad();const a=v.map(fn);return [...new Set(a)];};
const names=(v:unknown)=>{try{return hostname(v);}catch{return bad();}};
const flow=(v:unknown)=>v===''||v==='xtls-rprx-vision'?v:bad();
function partial(v:unknown,t?:string):Partial<Client>{
 const c=record(v,fields),transport=c.transport??t;
 if(Object.keys(c).length===0)return {};
 if(transport!=='reality'&&transport!=='xhttp')return bad();
 // Validate even incomplete drafts. Do not actually use these fixture values as candidate defaults.
 try {
  const full=normalizeClient({address:'valid.invalid',port:443,sni:'valid.invalid',...(transport==='reality'?{public_key:'A'.repeat(43)}:{}),...c,transport});
  return Object.fromEntries(Object.keys(c).map(k=>[k,full[k as keyof Client]]));
 }catch{return bad();}
}
export const draftClient=partial;
function localIP(v:unknown){if(v==='')return '';const s=names(v);if(!s.includes(':')&&!/^\d+\.\d+\.\d+\.\d+$/.test(s))return bad();return s;}
function candidate(v:unknown){
 const c=record(v,['tag','transport','listen','port','api_ok','flows','snames','short_ids','public_key','endpoint','external_port','path','host','mode','alpn','fingerprint']);
 const tag=safeString(c.tag,100);if(!/^[\p{L}\p{N}_.:@ -]+$/u.test(tag))return bad();
 if(c.transport!=='reality'&&c.transport!=='xhttp')return bad();
 const flows=array(c.flows,8,flow),snames=array(c.snames,32,names),short_ids=array(c.short_ids,64,v=>typeof v==='string'&&/^(?:[a-f0-9]{2}){0,8}$/i.test(v)?v.toLowerCase():bad());
 const hints:Record<string,unknown>={transport:c.transport};
 for(const [a,b] of Object.entries({endpoint:'address',external_port:'port',public_key:'public_key',path:'path',host:'host',mode:'mode',alpn:'alpn',fingerprint:'fingerprint'}))if(c[a]!==undefined)hints[b]=c[a];
 // An agent cannot advertise local, unspecified, private or link-local interfaces as external discoveries.
 if(hints.address!==undefined){
  const host=names(hints.address);
  if(/^(?:localhost(?:\.|$)|127\.|0\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|198\.1[89]\.|(?:22[4-9]|23\d|24\d|25[0-5])\.|::(?:1)?$|::ffff:|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:)/i.test(host))return bad();
  hints.address=host;
 }
 const normalized=partial(hints);return {tag,transport:c.transport,listen:localIP(c.listen),port:number(c.port,0,65535),api_ok:safeBool(c.api_ok),flows,snames,short_ids,hints:normalized};
}
export function descriptor(input:unknown){
 const d=record(input,['hostname','agent_version','xray_version','service_ok','api_ok','issue','candidates']);
 const host=d.hostname===''?'':names(d.hostname);
 if(!Array.isArray(d.candidates)||d.candidates.length>32)return bad();const candidates=d.candidates.map(candidate);
 if(new Set(candidates.map(x=>x.tag)).size!==candidates.length)return bad();
 return {hostname:host,agent_version:safeVersion(d.agent_version),xray_version:safeVersion(d.xray_version),service_ok:safeBool(d.service_ok),api_ok:safeBool(d.api_ok),issue:safeIssue(d.issue),candidates};
}
export type Descriptor=ReturnType<typeof descriptor>;
export type Candidate=Descriptor['candidates'][number];
export function checkHealth(input:unknown,inbound:string){
 const h=record(input,['api_ok','inbound','agent_version','xray_version','issue']);if(h.inbound!==inbound)return bad();
 return {api_ok:safeBool(h.api_ok),agent_version:safeVersion(h.agent_version),xray_version:safeVersion(h.xray_version),issue:safeIssue(h.issue)};
}
export function defaults(c?:Candidate){if(!c)return {};return {...c.hints,...(c.flows.length===1?{flow:c.flows[0]}:{}),...(c.snames.length===1?{sni:c.snames[0]}:{}),...(c.transport==='reality'&&c.short_ids.length===1?{short_id:c.short_ids[0]}:{})};}
export function profiles(client:Partial<Client>, c:Candidate|undefined, override?:{onexray:unknown;happ:unknown}): {problem:string; native?:boolean; one?:string; happ?:string; flow?:string}{
 const required=['transport','address','port','sni','flow',...(client.transport==='reality'?['public_key','short_id']:['path'])];
 if(required.some(k=>!(k in client)))return {problem:'missing_fields'};
 try{
  const v=normalizeClient(client);const pp=override??clientProfile(v);
  for(const p of [pp.onexray,pp.happ]){
   const actual=inspectDraft(p);
   if(JSON.stringify(actual)!==JSON.stringify(v))return {problem:'profile_mismatch'};
  }
  if(c&&(c.transport!==v.transport || c.flows.length>0&&!c.flows.includes(v.flow) ||
     (c.transport==='reality' && ((c.hints.public_key&&c.hints.public_key!==v.public_key)||(c.snames.length&&!c.snames.includes(v.sni))||(c.short_ids.length&&!c.short_ids.some(s=>s.padEnd(16,'0')===(v.short_id??'').padEnd(16,'0')))))))return {problem:'local_mismatch'};
  const valid=templates(pp.onexray,pp.happ,v.transport);
  return {...valid,native:Boolean(happVlessLink(JSON.parse(valid.happ))),problem:''};
 }catch{return {problem:'invalid_template'};}
}
