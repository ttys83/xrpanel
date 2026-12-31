import {normalizeNodeModel, type NodeModel, type NodeClientPolicy} from '../public/client-model.js';
import {hash} from './security';
import {uuidPattern, vlessUrl, render} from './config';
import {happVlessLink} from './happ';
import {parseVless} from '../public/vless-import.js';

export {normalizeNodeModel};
export type {NodeModel};
type Format = 'onexray'|'happ';
type ObjectValue = Record<string,any>;
const marker = '{{UUID}}';
const invalid = (code:string,field:string) => ({code,field,action:'Review the legacy configuration and migrate the VPS or remove the unsupported option.'});
function restricted(value:unknown, allowed:string[], path:string):ObjectValue {
  if(!value || typeof value!=='object' || Array.isArray(value))throw invalid('invalid_legacy_value',path);
  for(const key of Object.keys(value)){
    if(!allowed.includes(key))throw invalid('unsupported_setting',path);
  }
  return value as ObjectValue;
}
function equal(a:unknown,b:unknown):boolean {
  if(a===b)return true;
  if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
  const aa=a as ObjectValue,bb=b as ObjectValue;
  return Object.keys(aa).length===Object.keys(bb).length&&Object.keys(aa).every(k=>Object.hasOwn(bb,k)&&equal(aa[k],bb[k]));
}
function omitUndefined(input:ObjectValue):ObjectValue{
  return Object.fromEntries(Object.entries(input).filter(([,v])=>v!==undefined));
}
export function generateNodeProfile(input:NodeModel,format:Format,credential:string,label:string) {
  if(credential!==marker&&!uuidPattern.test(credential))throw new Error('Invalid stored credential');
  const model=normalizeNodeModel(input);
  const p=model.clients?.[format];
  const streamSettings={
    network:'xhttp',security:'tls',
    tlsSettings:omitUndefined({serverName:model.sni,alpn:model.alpn,fingerprint:model.fingerprint}),
    xhttpSettings:omitUndefined({path:model.path,host:model.host,mode:model.mode,extra:model.extra}),
  };
  return {...omitUndefined({inbounds:p?.inbounds,dns:p?.dns,routing:p?.routing}),remarks:'xrpanel | '+label,
    outbounds:[{...omitUndefined({tag:p?.tag}),protocol:'vless',settings:{address:model.address,port:model.port,id:credential,encryption:'none'},streamSettings}],
  };
}
export function generateNodeLink(input:NodeModel,credential:string,label:string) {
  if(!uuidPattern.test(credential))throw new Error('Invalid stored credential');
  const n=normalizeNodeModel(input);
  const params=new URLSearchParams({encryption:'none',type:'xhttp',security:'tls',sni:n.sni,path:n.path});
  for(const [k,v] of Object.entries({host:n.host,mode:n.mode,fp:n.fingerprint,alpn:n.alpn?.join(','),extra:n.extra===undefined?undefined:JSON.stringify(n.extra)})){
    if(v!==undefined)params.set(k,v);
  }
  const address=n.address.includes(':')?'['+n.address+']':n.address;
  return 'vless://'+credential+'@'+address+':'+n.port+'?'+params.toString().replaceAll('+','%20')+'#'+encodeURIComponent('xrpanel | '+label);
}

export interface LegacyNode {
  id:string;label:string;inbound:string;transport:string;flow:string;onexray:string;happ:string;
}
export interface NodeEvidence {
  // Attested by agent/installer on the selected inbound, using actual nginx
  // mapping; a matching legacy profile alone is not evidence of this.
  standard_verified?:boolean;
  inbound?:string;
  client_verified?:boolean;
}
type Issue=ReturnType<typeof invalid>;
export interface ConversionReport {
  id:string;label:string;status:'ready'|'blocked'|'verification_required';issues:Issue[];model?:NodeModel;
}
export function nodeSourceRevision(row:LegacyNode) {
  return hash(JSON.stringify([row.id,row.label,row.inbound,row.transport,row.flow,row.onexray,row.happ]));
}
function legacy(raw:string,format:Format){
  const prefix=format+'.';
  let parsed:unknown;try{parsed=JSON.parse(raw);}catch{throw invalid('invalid_json',format);}
  if(JSON.stringify(parsed).split(marker).length!==2)throw invalid('invalid_account_marker',format);
  const p=restricted(parsed,['remarks','meta','outbounds','inbounds','dns','routing'],format);
  if(p.meta!==undefined&&p.meta!==null)throw invalid('unsupported_setting',prefix+'meta');
  if(!Array.isArray(p.outbounds)||p.outbounds.length!==1)throw invalid('ambiguous_outbound',prefix+'outbounds');
  const out=restricted(p.outbounds[0],['tag','protocol','settings','streamSettings'],prefix+'outbounds');
  if(out.protocol!=='vless')throw invalid('unsupported_transport',prefix+'protocol');
  const settingNames=['address','port','id','encryption','flow'];
  const rawSettings=out.settings;
  const nested=Array.isArray(rawSettings?.vnext);
  const s=restricted(rawSettings,nested?['vnext']:['vnext',...settingNames],prefix+'settings');
  let endpoint=s,account=s;
  if(nested){
    if(s.vnext.length!==1)throw invalid('ambiguous_endpoint',prefix+'settings');
    endpoint=restricted(s.vnext[0],['address','port','users'],prefix+'settings.vnext');
    if(!Array.isArray(endpoint.users)||endpoint.users.length!==1)throw invalid('ambiguous_account',prefix+'settings.vnext.users');
    account=restricted(endpoint.users[0],['id','encryption','flow'],prefix+'settings.vnext.users');
  }else if(s.vnext!==undefined&&s.vnext!==null)throw invalid('invalid_legacy_value',prefix+'settings.vnext');
  if(account.id!==marker||account.encryption!=='none'||(account.flow??'')!=='')throw invalid('unsupported_account',prefix+'settings');
  const stream=restricted(out.streamSettings,['network','security','tlsSettings','xhttpSettings'],prefix+'streamSettings');
  if(stream.network!=='xhttp'||stream.security!=='tls')throw invalid('unsupported_transport',prefix+'streamSettings');
  const tls=restricted(stream.tlsSettings,['serverName','alpn','fingerprint','allowInsecure'],prefix+'tlsSettings');
  if(tls.allowInsecure!==undefined&&tls.allowInsecure!==false)throw invalid('unsafe_tls',prefix+'tlsSettings');
  const x=restricted(stream.xhttpSettings,['path','host','mode','extra'],prefix+'xhttpSettings');
  if(typeof x.path!=='string'||x.path==='/')throw invalid('standard_path_required',prefix+'xhttpSettings.path');
  const model=omitUndefined({version:1,transport:'xhttp',address:endpoint.address,port:endpoint.port,sni:tls.serverName,
    fingerprint:tls.fingerprint,alpn:tls.alpn,path:x.path,host:x.host,mode:x.mode,extra:x.extra});
  const policy=omitUndefined({tag:out.tag,inbounds:p.inbounds,dns:p.dns,routing:p.routing});
  try {
    const normalized=normalizeNodeModel({...model,clients:Object.keys(policy).length?{[format]:policy}:undefined});
    const {clients,...transport}=normalized;
    return {transport,policy:clients?.[format]};
  }catch{throw invalid('unrepresentable_profile',format);}
}
export function convertLegacyNode(row:LegacyNode,evidence?:NodeEvidence):ConversionReport {
  const result:ConversionReport={id:row.id,label:row.label,status:'blocked',issues:[]};
  if(row.transport!=='xhttp'||row.flow!==''){result.issues.push(invalid('unsupported_node','transport'));return result;}
  const values:Partial<Record<Format,ReturnType<typeof legacy>>>={};
  for(const format of ['onexray','happ'] as const){
    try{values[format]=legacy(row[format],format);}
    catch(e){result.issues.push(typeof e==='object'&&e!==null&&'code' in e?e as Issue:invalid('invalid_legacy_value',format));}
  }
  if(result.issues.length)return result;
  const one=values.onexray!,happ=values.happ!;
  if(!equal(one.transport,happ.transport)){
    for(const field of Object.keys({...one.transport,...happ.transport})){
      if(!equal((one.transport as ObjectValue)[field],(happ.transport as ObjectValue)[field]))result.issues.push(invalid('template_mismatch',field));
    }
    return result;
  }
  const clients:Partial<Record<Format,NodeClientPolicy>>={};
  if(one.policy)clients.onexray=one.policy;
  if(happ.policy)clients.happ=happ.policy;
  const model=normalizeNodeModel({...one.transport,...Object.keys(clients).length?{clients}:{}});
  // Verify the actual generators, not just extraction. Use only a synthetic
  // credential and label; comparison errors never include either source.
  try{
    for(const format of ['onexray','happ'] as const){
      const generated=generateNodeProfile(model,format,marker,'verification');
      const projected=legacy(JSON.stringify(generated),format);
      if(!equal(values[format],projected))throw Error('profile mismatch');
    }
    const testUUID='00000000-0000-4000-8000-000000000057';
    const newLink=generateNodeLink(model,testUUID,'verification');
    const oldLink=vlessUrl(row.onexray,testUUID,'verification');
    if(!oldLink)throw Error('old link unavailable');
    const newConnection=parseVless(newLink).client;
    if(!equal(parseVless(oldLink).client,newConnection))throw Error('old direct link mismatch');
    const oldNative=happVlessLink(render(row.happ,testUUID,'verification'));
    if(oldNative&&!equal(parseVless(oldNative).client,newConnection))throw Error('old native link mismatch');
  }catch{
    result.issues.push(invalid('generation_mismatch','subscription'));
    return result;
  }
  result.model=model;
  if(!evidence?.standard_verified||evidence.inbound!==row.inbound){
    result.issues.push({code:'standard_not_verified',field:'inbound',action:'Verify the selected local Xray inbound, Nginx mapping and TLS externally.'});
  }
  if(!evidence?.client_verified)result.issues.push({code:'client_not_verified',field:'subscription',action:'Test updates from old URLs and the previously issued VLESS link with actual clients.'});
  result.status=result.issues.length?'verification_required':'ready';
  return result;
}
// Never expose the model in a human-readable report or log; it contains the
// closed path. A restricted apply plan is a separate artifact.
export function redactConversion(report:ConversionReport):Omit<ConversionReport,'model'> {
  const {model,...safe}=report;return safe;
}
