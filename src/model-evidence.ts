import {normalizeNodeModel,convertLegacyNode,type LegacyNode} from './node-model';
import {HttpError} from './security';
export {nodeSourceRevision} from './node-model';

function record(v:unknown):Record<string,unknown>|null{
 return v!==null&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:null;
}
// Explicit revision-bound operator attestation, not an automatic external
// client probe. The evidence records only the identity and positive gates;
// never include profiles, UUID credentials, tokens, or the closed path.
export function verifiedPlanModel(row:LegacyNode,revision:string,raw:unknown):string{
 const item=record(raw);
 if(!item||item.id!==row.id||item.revision!==revision)throw new HttpError(409,'stale_model_plan');
 const e=record(item.evidence);
 if(!e||Object.keys(e).sort().join(',')!=='client_verified,id,inbound,revision,standard_verified'||
  e.id!==row.id||e.revision!==revision||e.inbound!==row.inbound||e.standard_verified!==true||e.client_verified!==true)
  throw new HttpError(409,'model_verification_required');
 if(Object.keys(item).sort().join(',')!=='evidence,id,model,revision')throw new HttpError(400,'invalid_model_plan');
 const converted=convertLegacyNode(row,{inbound:row.inbound,standard_verified:true,client_verified:true});
 if(converted.status!=='ready'||!converted.model)throw new HttpError(409,'model_blocked');
 let model:string;
 try{model=JSON.stringify(normalizeNodeModel(item.model));}catch{throw new HttpError(400,'invalid_model_plan')}
 if(model!==JSON.stringify(converted.model))throw new HttpError(409,'model_mismatch');
 return model;
}
