import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createServer } from 'node:http';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
const run=promisify(execFile), cores=[process.env.XRPANEL_TEST_XRAY,process.env.XRPANEL_TEST_XRAY_MODERN].filter(Boolean), assets=process.env.XRPANEL_TEST_GEODATA;
const model={version:1,transport:'xhttp',address:'node.example',port:443,sni:'node.example',host:'edge.example',path:'/closed',mode:'packet-up',alpn:['h2'],fingerprint:'chrome',extra:{xPaddingBytes:'100-1000'}};
async function listen(host='127.0.0.1'){
 const s=createServer((req,res)=>res.end(req.socket.remoteAddress));
 await new Promise((ok,err)=>s.listen(0,host,ok).once('error',err));return s;
}
async function stopProcess(p){if(!p||p.exitCode!==null||p.signalCode!==null)return;await new Promise(ok=>{p.once('exit',ok);p.kill('SIGTERM');});}
const close = s=>new Promise(r=>s.close(r));
test('real Xray: both modes validate the generated transport and route domains, sniffing, IP and DNS fallback', {skip:!cores.length||!assets,timeout:60000},async()=>{
 const bundle=await build({stdin:{contents:"export * from './src/node-model.ts';export * from './src/routing.ts';",resolveDir:process.cwd()},bundle:true,format:'esm',write:false,platform:'node'});
 const m=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
 const dir=await mkdtemp(path.join(tmpdir(),'xrpanel-mode-'));
 const servers=[];let child;
 try{
  const a=await listen(),b=await listen('127.0.0.2');servers.push(a,b);
  const target=a.address().port,range=b.address().port;
  const env={...process.env,XRAY_LOCATION_ASSET:path.resolve(assets)};
  for(const core of cores){
   for(const mode of ['exclude','selective']){
    const s=await listen();const port=s.address().port;await close(s);
    const profile=m.generateNodeProfile(model,'happ','00000000-0000-4000-8000-000000000057','test');
    const rules={domains:['selected.xrpanel-routing-test.net','sniff.xrpanel-routing-test.net'],ips:['127.0.0.2/32','2001:db8::/32'],geosite:['private'],geoip:[]};
    const c=m.compileRouting(profile,rules,'socks',mode);
    const config={...profile,routing:c.routing,outbounds:c.outbounds,inbounds:c.inbounds};
    config.inbounds[0].port=port;
    const file=path.join(dir,mode+'.json');
    await writeFile(file,JSON.stringify(config));
    // Validate the genuine VLESS stream and both GeoData types with the core.
    await run(core,['run','-test','-config',file],{env});
    const geoIP=structuredClone(config);geoIP.routing.rules[1].ip.push('geoip:private');
    await writeFile(file,JSON.stringify(geoIP));
    await run(core,['run','-test','-config',file],{env});
    // Projection: use two real freedom exits with distinguishable source
    // addresses; this measures routing without hitting an external VPN.
    config.outbounds=config.outbounds.map(o=>({tag:o.tag,protocol:'freedom',sendThrough:o.protocol==='vless'?'127.0.0.2':'127.0.0.1',streamSettings:{sockopt:{domainStrategy:'UseIP'}}}));
    config.dns={hosts:{'selected.xrpanel-routing-test.net':'127.0.0.1','other.xrpanel-routing-test.net':'127.0.0.1','x.selected.xrpanel-routing-test.net':'127.0.0.1','sniff.xrpanel-routing-test.net':'127.0.0.1','resolved.xrpanel-routing-test.net':'127.0.0.2'},servers:['localhost']};
    await writeFile(file,JSON.stringify(config));
    child=spawn(core,['run','-config',file],{env,stdio:'ignore'});
    const via=async(host,n,header)=> (await run('curl',['--max-time','2','--fail','--silent','--show-error','--noproxy','','--proxy','socks5h://127.0.0.1:'+port,...header?['--header','Host: '+header]:[],'http://'+host+':'+n])).stdout;
    const match=mode==='selective'?'127.0.0.2':'127.0.0.1',unmatch=mode==='selective'?'127.0.0.1':'127.0.0.2';
    let ready=false;for(let i=0;i<30;i++){try{ready=await via('127.0.0.1',target)===unmatch;if(ready)break;}catch{}await new Promise(r=>setTimeout(r,150));}
    assert.ok(ready,core+' '+mode+' default route');
    assert.equal(await via('selected.xrpanel-routing-test.net',target),match);
    assert.equal(await via('x.selected.xrpanel-routing-test.net',target),match);
    assert.equal(await via('127.0.0.1',target,'sniff.xrpanel-routing-test.net'),match);
    assert.equal(await via('127.0.0.2',range),match);
    assert.equal(await via('resolved.xrpanel-routing-test.net',range),match,'DNS/IP second pass must remain available');
    assert.equal(await via('other.xrpanel-routing-test.net',target),unmatch);
    await stopProcess(child);child=undefined;
   }
  }
 }finally{await stopProcess(child);for(const s of servers)await close(s);await rm(dir,{recursive:true,force:true});}
});
