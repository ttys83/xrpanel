#!/usr/bin/env node
// Offline prepare-only. Input is the restricted copy export and the verified
// private plan emitted by node-preflight. Output contains profile paths and
// must remain mode 0600. It is never executed by this script.
import {readFile,writeFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {build} from 'esbuild';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
const fields=['id','label','inbound','transport','flow','onexray','happ'];
function fail(){console.error('Could not generate CAS SQL from protected profile copy and verified plan. No values printed.');process.exit(1)}
async function main(){
 const opts={};for(let i=2;i<process.argv.length;i+=2){const k=process.argv[i];if(!['--sqlite','--json','--route-sets','--plan','--output'].includes(k)||!process.argv[i+1]||opts[k])fail();opts[k]=process.argv[i+1]}
 if(Boolean(opts['--sqlite'])===Boolean(opts['--json'])||!opts['--plan']||!opts['--output']||Boolean(opts['--json'])!==Boolean(opts['--route-sets']))fail();
 let source,routeSource;if(opts['--sqlite']){const db=new DatabaseSync(opts['--sqlite'],{readOnly:true});try{source=db.prepare('SELECT id,label,inbound,transport,flow,onexray,happ FROM nodes ORDER BY id').all();const cols=db.prepare('PRAGMA table_info(route_sets)').all();routeSource=db.prepare('SELECT id,name,rules,version'+(cols.some(c=>c.name==='mode')?',mode':'')+' FROM route_sets ORDER BY id').all()}finally{db.close()}}
 else{source=JSON.parse(await readFile(opts['--json'],'utf8'));routeSource=JSON.parse(await readFile(opts['--route-sets'],'utf8'));}
 if(!Array.isArray(source)||source.some(r=>fields.some(k=>typeof r[k]!=='string'))||new Set(source.map(r=>r.id)).size!==source.length)fail();
 const plan=JSON.parse(await readFile(opts['--plan'],'utf8'));if(plan.version!==1||!Array.isArray(plan.nodes)||plan.nodes.length!==source.length||Object.keys(plan).sort().join(',')!=='nodes,source_revision,version'||new Set(plan.nodes.map(p=>p?.id)).size!==source.length)fail();
 const b=await build({entryPoints:[root+'src/model-evidence.ts'],bundle:true,format:'esm',write:false,platform:'node',logLevel:'silent'});
 const {verifiedPlanModel,nodeSourceRevision}=await import('data:text/javascript;base64,'+Buffer.from(b.outputFiles[0].text).toString('base64'));
 const routeBundle=await build({entryPoints:[root+'src/migration-route-check.ts'],bundle:true,format:'esm',write:false,platform:'node',logLevel:'silent'});
 const {checkMigrationRoutes}=await import('data:text/javascript;base64,'+Buffer.from(routeBundle.outputFiles[0].text).toString('base64'));
 const routes=checkMigrationRoutes(routeSource);if(!routes.ready)fail();
 const next=[],revisions=[];
 for(const raw of source.sort((a,b)=>a.id.localeCompare(b.id))){
  const r=Object.fromEntries(fields.map(k=>[k,raw[k]])),revision=await nodeSourceRevision(r),item=plan.nodes.find(p=>p.id===r.id);
  const model=verifiedPlanModel(r,revision,item);
  revisions.push([r.id,revision]);next.push({...r,next:model});
 }
 if(createHash('sha256').update(JSON.stringify(revisions)).digest('base64url')!==plan.source_revision)fail();
 // Full source-set CAS in ONE atomic D1 statement. Expected changes must be
 // checked before deploying the 1.3 reader; a drift causes zero changes.
 const j="'"+JSON.stringify(next).replaceAll("'","''")+"'",rj="'"+JSON.stringify(routes.rows).replaceAll("'","''")+"'";
 const guard="(SELECT count(*) FROM nodes WHERE lifecycle<>'retired')=json_array_length("+j+") AND NOT EXISTS(SELECT 1 FROM json_each("+j+") j LEFT JOIN nodes n ON n.id=json_extract(j.value,'$.id') WHERE n.id IS NULL OR n.lifecycle='retired' OR n.label<>json_extract(j.value,'$.label') OR n.inbound<>json_extract(j.value,'$.inbound') OR n.transport<>json_extract(j.value,'$.transport') OR n.flow<>json_extract(j.value,'$.flow') OR n.onexray<>json_extract(j.value,'$.onexray') OR n.happ<>json_extract(j.value,'$.happ') OR (n.model IS NOT NULL AND n.model<>json_extract(j.value,'$.next'))) AND (SELECT count(*) FROM route_sets)=json_array_length("+rj+") AND NOT EXISTS(SELECT 1 FROM json_each("+rj+") j LEFT JOIN route_sets r ON r.id=json_extract(j.value,'$.id') WHERE r.id IS NULL OR r.name<>json_extract(j.value,'$.name') OR r.rules<>json_extract(j.value,'$.rules') OR r.mode<>json_extract(j.value,'$.mode') OR r.version<>json_extract(j.value,'$.version'))";
 // Avoid D1 100KB statement limit. Larger installations should use the
 // authenticated batching endpoint in an isolated maintenance deployment.
 const sql="UPDATE nodes SET model=(SELECT json_extract(j.value,'$.next') FROM json_each("+j+") j WHERE json_extract(j.value,'$.id')=nodes.id) WHERE lifecycle<>'retired' AND model IS NULL AND "+guard+";\n";
 if(Buffer.byteLength(sql)>95000)fail();
 await writeFile(opts['--output'],sql,{flag:'wx',mode:0o600});console.log(JSON.stringify({expected_nodes:next.length,source_revision:plan.source_revision}));
}
main().catch(fail);
