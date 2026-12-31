import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {build} from 'esbuild';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {tmpdir} from 'node:os';
import path from 'node:path';
const run=promisify(execFile);
const digest=b=>createHash('sha256').update(b).digest('hex');
const bytes=(field,...chunks)=>{const body=Buffer.concat(chunks.map(x=>typeof x==='string'?Buffer.from(x):Buffer.from(x)));return Buffer.concat([Buffer.from([field*8+2,body.length]),body]);};
const site=bytes(1,bytes(1,'EXAMPLE'),bytes(2,Buffer.from([8,2]),bytes(2,'example.org')));
const ip=bytes(1,bytes(1,'TEST'),bytes(2,bytes(1,[192,0,2,0]),Buffer.from([16,24])));
test('verified GeoData catalog parses both complete files, validates checksums and categorizes immutable mirror',async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),'geo130-'));
 try{
  const w=async(kind,b)=>{await writeFile(path.join(dir,kind+'.dat'),b);await writeFile(path.join(dir,kind+'.dat.sha256sum'),digest(b)+'  '+kind+'.dat\n');};
  await w('geosite',site);await w('geoip',ip);
  const routes=path.join(dir,'used.json');
  await writeFile(routes,JSON.stringify([{geosite:['example'],geoip:['test']}]));
  const cmd=['scripts/geodata-catalog.py','202612302203',dir,'--mirror','--required-json',routes];
  const r=JSON.parse((await run('python3',cmd)).stdout);
  assert.equal(r.geosite.categories[0],'example');assert.equal(r.geoip.categories[0],'test');assert.equal(r.geoip.sha256,digest(ip));assert.equal(r.geosite.url,'https://github.com/ttys83/xrpanel/releases/download/geodata-202612302203/geosite.dat');
  await writeFile(routes,JSON.stringify([{geosite:['missing'],geoip:['test']}]));
  await assert.rejects(run('python3',cmd));
  await writeFile(routes,JSON.stringify([{geosite:['example'],geoip:['test']}]));
  for(const broken of [bytes(1,bytes(1,'EXAMPLE'),Buffer.from([18,30,1])),bytes(1,bytes(1,'EXAMPLE'),bytes(2,Buffer.from([16,1]))),Buffer.concat([site,bytes(1,bytes(1,'EXAMPLE'))])]){
   await w('geosite',broken);await assert.rejects(run('python3',cmd));
  }
  await w('geosite',site);
  await writeFile(path.join(dir,'geoip.dat.sha256sum'),'0'.repeat(64)+'  geoip.dat\n');await assert.rejects(run('python3',cmd));
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('Worker verifier rejects a malformed nested domain/CIDR even when file hash is correct',async()=>{
 const bundle=await build({entryPoints:['src/geodata.ts'],bundle:true,format:'esm',write:false,platform:'node'});
 const m=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
 assert.deepEqual(m.inspectGeoDat(site,'geosite'),['example']);
 assert.deepEqual(m.inspectGeoDat(ip,'geoip'),['test']);
 assert.deepEqual(await m.verifyGeoAssetBytes(ip,'geoip',digest(ip)),['test']);
 await assert.rejects(m.verifyGeoAssetBytes(ip,'geoip','0'.repeat(64)));
 for(const b of [bytes(1,bytes(1,'EXAMPLE'),Buffer.from([18,30,1])),bytes(1,bytes(1,'EXAMPLE'),bytes(2,Buffer.from([16,1]))),Buffer.concat([site,bytes(1,bytes(1,'EXAMPLE'))])]){
  assert.throws(()=>m.inspectGeoDat(b,'geosite'));
 }
 const badIP=bytes(1,bytes(1,'TEST'),bytes(2,bytes(1,[192,0,2,0]),Buffer.from([16,80])));
 await assert.rejects(m.verifyGeoAssetBytes(badIP,'geoip',digest(badIP)));
});
