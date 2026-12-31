#!/usr/bin/env node
// Offline conversion of a restricted JSON export or SQLite COPY. No network,
// no D1 API, no mutation or automatic apply. Default output is redacted.
import {readFile,writeFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {build} from 'esbuild';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
const root=fileURLToPath(new URL('../',import.meta.url));
const fields=['id','label','inbound','transport','flow','onexray','happ'];
function fail(message) { console.error(message);process.exit(1); }
async function main(){
 const opts={};
 const args=process.argv.slice(2);
 for(let i=0;i<args.length;i+=2){
  if(!['--sqlite','--json','--evidence','--plan'].includes(args[i])||opts[args[i]]||!args[i+1])fail('Usage: node scripts/node-preflight.mjs (--sqlite COPY.sqlite | --json PROFILES.json) [--evidence EVIDENCE.json] [--plan RESTRICTED.json]');
  opts[args[i]]=args[i+1];
 }
 if(Boolean(opts['--sqlite'])===Boolean(opts['--json']))fail('Choose exactly one restricted offline source.');
 let rows;
 if(opts['--sqlite']){
  const db=new DatabaseSync(opts['--sqlite'],{readOnly:true});
  try {rows=db.prepare('SELECT id,label,inbound,transport,flow,onexray,happ FROM nodes ORDER BY id').all();}
  finally{db.close();}
 }else{rows=JSON.parse(await readFile(opts['--json'],'utf8'));}
 if(!Array.isArray(rows)||rows.some(row=>!row||fields.some(f=>typeof row[f]!=='string'))||new Set(rows.map(r=>r.id)).size!==rows.length)fail('Invalid profile export.');
 const evidence=opts['--evidence']?JSON.parse(await readFile(opts['--evidence'],'utf8')):[];
 if(!Array.isArray(evidence)||evidence.some(e=>!e||typeof e.id!=='string'||typeof e.revision!=='string'||typeof e.inbound!=='string'||typeof e.client_verified!=='boolean'||typeof e.standard_verified!=='boolean')||new Set(evidence.map(e=>e.id)).size!==evidence.length)fail('Invalid evidence file.');
 const bundle=await build({entryPoints:[root+'src/node-model.ts'],bundle:true,format:'esm',write:false,platform:'node',logLevel:'silent'});
 const {convertLegacyNode,nodeSourceRevision,redactConversion}=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
 const report=[],models=[];
 for(const raw of rows.sort((a,b)=>a.id.localeCompare(b.id))){
  const row=Object.fromEntries(fields.map(f=>[f,raw[f]]));
  const revision=await nodeSourceRevision(row);
  const proof=evidence.find(e=>e.id===row.id&&e.revision===revision);
  const item=convertLegacyNode(row,proof);
  report.push({...redactConversion(item),revision});
  if(item.status==='ready')models.push({id:row.id,revision,model:item.model,evidence:{id:row.id,revision,inbound:row.inbound,standard_verified:true,client_verified:true}});
 }
 const source_revision=createHash('sha256').update(JSON.stringify(report.map(r=>[r.id,r.revision]))).digest('base64url');
 console.log(JSON.stringify({version:1,source_revision,ready:models.length,total:rows.length,nodes:report},null,2));
 if(opts['--plan']){
  if(models.length!==rows.length)fail('Migration plan not written: resolve every blocked or unverified node first.');
  await writeFile(opts['--plan'],JSON.stringify({version:1,source_revision,nodes:models},null,2)+'\n',{mode:0o600,flag:'wx'});
 }
}
main().catch(()=>fail('Preflight failed. Check restricted source/evidence files and destination. Raw profile values are not logged.'));
