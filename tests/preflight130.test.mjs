import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,stat,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {clientProfile} from '../public/client-model.js';
const run=promisify(execFile);
const client={transport:'xhttp',address:'node.example',port:443,sni:'node.example',path:'/secret-value',flow:'',mode:'packet-up'};
const template=clientProfile(client);
const row={id:'a',label:'node',inbound:'inside',transport:'xhttp',flow:'',onexray:JSON.stringify(template.onexray),happ:JSON.stringify(template.happ)};
const digest=row=>createHash('sha256').update(JSON.stringify([row.id,row.label,row.inbound,row.transport,row.flow,row.onexray,row.happ])).digest('base64url');
test('read-only preflight accepts sqlite copy, redacts output and prevents unverified migration plan',async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),'node-preflight-'));
 try{
  const file=path.join(dir,'copy.sqlite'), proof=path.join(dir,'evidence.json'), plan=path.join(dir,'plan.json');
  const db=new DatabaseSync(file);
  db.exec('create table nodes(id,label,inbound,transport,flow,onexray,happ)');
  db.prepare('insert into nodes values(?,?,?,?,?,?,?)').run(...Object.values(row));
  db.close();
  const before=await readFile(file);
  const a=await run(process.execPath,['scripts/node-preflight.mjs','--sqlite',file]);
  const report=JSON.parse(a.stdout);assert.equal(report.nodes[0].status,'verification_required');assert.ok(!a.stdout.includes(client.path));
  assert.deepEqual(await readFile(file),before);
  await assert.rejects(run(process.execPath,['scripts/node-preflight.mjs','--sqlite',file,'--plan',plan]));
  await assert.rejects(stat(plan));
  await writeFile(proof,JSON.stringify([{id:row.id,revision:digest(row),standard_verified:true,inbound:row.inbound,client_verified:true}]),{mode:0o600});
  const b=await run(process.execPath,['scripts/node-preflight.mjs','--sqlite',file,'--evidence',proof,'--plan',plan]);
  assert.ok(!b.stdout.includes(client.path));assert.equal(JSON.parse(b.stdout).nodes[0].status,'ready');
  assert.equal((await stat(plan)).mode&0o777,0o600);
  const data=JSON.parse(await readFile(plan,'utf8'));assert.equal(data.nodes[0].revision,digest(row));assert.equal(data.nodes[0].model.path,client.path);
  assert.deepEqual(data.nodes[0].evidence,{id:row.id,revision:digest(row),inbound:row.inbound,standard_verified:true,client_verified:true});
  await assert.rejects(run(process.execPath,['scripts/node-preflight.mjs','--sqlite',file,'--evidence',proof,'--plan',plan]),'cannot overwrite plan');
  assert.deepEqual(await readFile(file),before);
 } finally{await rm(dir,{recursive:true,force:true});}
});
test('stale evidence cannot certify changed configuration',async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),'node-preflight-'));
 try{
  const file=path.join(dir,'input.json'),proof=path.join(dir,'proof.json');
  await writeFile(file,JSON.stringify([{...row,onexray:row.onexray+' '}]),{mode:0o600});
  await writeFile(proof,JSON.stringify([{id:row.id,revision:digest(row),standard_verified:true,inbound:row.inbound,client_verified:true}]),{mode:0o600});
  const r=await run(process.execPath,['scripts/node-preflight.mjs','--json',file,'--evidence',proof]);
  assert.equal(JSON.parse(r.stdout).nodes[0].status,'verification_required');assert.ok(!r.stdout.includes(client.path));
 }finally{await rm(dir,{recursive:true,force:true});}
});
