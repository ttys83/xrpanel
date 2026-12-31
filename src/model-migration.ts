import {convertLegacyNode,nodeSourceRevision,redactConversion,type LegacyNode} from './node-model';
import {verifiedPlanModel} from './model-evidence';
import {checkMigrationRoutes} from './migration-route-check';
import {activeGeo} from './geodata-store';
import {hash,HttpError,type Env} from './security';
const sql=(e:Env,s:string,...a:unknown[])=>e.DB.prepare(s).bind(...a);
type Row=LegacyNode&{model:string|null};
async function rows(e:Env){return (await sql(e,"SELECT id,label,inbound,transport,flow,onexray,happ,model FROM nodes WHERE lifecycle<>'retired' ORDER BY id").all<Row>()).results;}
async function revisions(source:Row[]){
 const nodes=await Promise.all(source.map(async r=>({id:r.id,revision:await nodeSourceRevision(r)})));
 return {nodes,source_revision:await hash(JSON.stringify(nodes.map(n=>[n.id,n.revision])))};
}
async function routeChecks(e:Env){
 const routes=await sql(e,'SELECT id,name,rules,version,mode FROM route_sets ORDER BY id').all();
 return checkMigrationRoutes(routes.results,await activeGeo(e));
}
export async function modelPreflight(e:Env){
 const source=await rows(e),rev=await revisions(source),routes=await routeChecks(e);
 return {version:1,source_revision:rev.source_revision,total:source.length,route_sets:routes.reports,route_sets_ready:routes.ready,nodes:source.map((r,i)=>({...redactConversion(convertLegacyNode(r)),revision:rev.nodes[i].revision,applied:r.model!==null}))};
}
export async function applyModels(e:Env,actor:string,input:Record<string,unknown>){
 if(input.version!==1||!Array.isArray(input.nodes)||typeof input.source_revision!=='string'||Object.keys(input).sort().join(',')!=='nodes,source_revision,version')throw new HttpError(400,'invalid_model_plan');
 const source=await rows(e),rev=await revisions(source),routes=await routeChecks(e);
 if(!routes.ready)throw new HttpError(409,'route_migration_blocked');
 if(input.source_revision!==rev.source_revision||input.nodes.length!==source.length)throw new HttpError(409,'stale_model_plan');
 const expected=new Map(input.nodes.map(p=>[p?.id,p]));
 if(expected.size!==source.length)throw new HttpError(409,'stale_model_plan');
 const candidates=source.map((r,i)=>{
  const model=verifiedPlanModel(r,rev.nodes[i].revision,expected.get(r.id));
  if(r.model!==null&&r.model!==model)throw new HttpError(409,'stale_model_plan');
  return {...r,next:model};
 });
 // Full set/row CAS. The predicate remains stable when only model changes:
 // compare all legacy source fields and allow NULL or expected model.
 const plan=JSON.stringify(candidates),routePlan=JSON.stringify(routes.rows);
 const guard="(SELECT count(*) FROM nodes WHERE lifecycle<>'retired')=json_array_length(?) AND NOT EXISTS(SELECT 1 FROM json_each(?) j LEFT JOIN nodes n ON n.id=json_extract(j.value,'$.id') WHERE n.id IS NULL OR n.lifecycle='retired' OR n.label<>json_extract(j.value,'$.label') OR n.inbound<>json_extract(j.value,'$.inbound') OR n.transport<>json_extract(j.value,'$.transport') OR n.flow<>json_extract(j.value,'$.flow') OR n.onexray<>json_extract(j.value,'$.onexray') OR n.happ<>json_extract(j.value,'$.happ') OR (n.model IS NOT NULL AND n.model<>json_extract(j.value,'$.next'))) AND (SELECT count(*) FROM route_sets)=json_array_length(?) AND NOT EXISTS(SELECT 1 FROM json_each(?) j LEFT JOIN route_sets r ON r.id=json_extract(j.value,'$.id') WHERE r.id IS NULL OR r.name<>json_extract(j.value,'$.name') OR r.rules<>json_extract(j.value,'$.rules') OR r.mode<>json_extract(j.value,'$.mode') OR r.version<>json_extract(j.value,'$.version'))";
 const out=await e.DB.batch([
  sql(e,"SELECT 1 AS ok WHERE "+guard,plan,plan,routePlan,routePlan),
  sql(e,"INSERT INTO audit(at,actor,action,target) SELECT ?,?,'node.model_migrated',id FROM nodes WHERE lifecycle<>'retired' AND model IS NULL AND "+guard,Date.now(),actor,plan,plan,routePlan,routePlan),
  sql(e,"UPDATE nodes SET model=(SELECT json_extract(j.value,'$.next') FROM json_each(?) j WHERE json_extract(j.value,'$.id')=nodes.id) WHERE lifecycle<>'retired' AND model IS NULL AND "+guard,plan,plan,plan,routePlan,routePlan)
 ]);
 if(!out[0].results.length)throw new HttpError(409,'stale_model_plan');
 return {applied:out[2].meta.changes,total:source.length,source_revision:rev.source_revision};
}
