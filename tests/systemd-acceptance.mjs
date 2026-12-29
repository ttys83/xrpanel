// Opt-in: use ONLY inside an empty disposable root/systemd VM. Leaves the VM for inspection.
// Nothing runs against production. The fixture refuses to overwrite an existing agent.
import assert from 'node:assert/strict';
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';
import {access,copyFile,mkdir,mkdtemp,writeFile,readFile,stat} from 'node:fs/promises';
import {createServer} from 'node:net';
import path from 'node:path';
import {fixture} from './onboarding-fixture.mjs';
import {parseVless} from '../public/vless-import.js';
const run=promisify(execFile), root=process.cwd();
if(process.env.XRPANEL_DISPOSABLE_VM!=='1'||process.getuid()!==0||!(await readFile('/proc/1/comm','utf8')).startsWith('systemd'))throw Error('Requires XRPANEL_DISPOSABLE_VM=1 in a fresh root/systemd VM');
for(const p of ['/etc/xrpanel','/var/lib/xrpanel','/etc/systemd/system/xrpanel-agent.service','/usr/local/bin/xrpanel-agent']){
 try{await access(p);throw Error('Refusing to overwrite '+p);}catch(e){if(e.code!=='ENOENT')throw e;}
}
const release=path.resolve(process.env.XRPANEL_TEST_RELEASE??''),xraySource=process.env.XRPANEL_TEST_XRAY;
if(!xraySource||!process.env.XRPANEL_TEST_RELEASE)throw Error('Set XRPANEL_TEST_RELEASE to the LOCAL test-signed release and XRPANEL_TEST_XRAY to a verified Xray 26.11.9');
const work=await mkdtemp('/var/tmp/xrpanel-systemd-test-'),lib=await mkdtemp('/usr/local/lib/xrpanel-acceptance-'),xray=lib+'/xray';
await run('chmod',['755',lib]);await copyFile(xraySource,xray);await run('chmod',['755',xray]);
const port=()=>new Promise(resolve=>{const s=createServer().listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
const api='127.0.0.1:'+await port(), tag='local-xhttp',existing='00000000-0000-4000-8000-000000000057';
const config=lib+'/split';await mkdir(config,{mode:0o700});
await writeFile(config+'/00-api.json',JSON.stringify({api:{tag:'api',listen:api,services:['HandlerService']},outbounds:[{protocol:'freedom'}]}));
await writeFile(config+'/10-in.json',JSON.stringify({inbounds:[{tag,listen:'127.0.0.1',port:await port(),protocol:'vless',settings:{decryption:'none',clients:[{id:existing,email:'local-manual@fixture.invalid'}]},streamSettings:{network:'xhttp',xhttpSettings:{path:'/internal'}}}]}));
const unit='xrpanel-local-acceptance.service';await writeFile('/run/systemd/system/'+unit,'[Service]\nExecStart='+xray+' run -confdir '+config+'\n');
const sys=(...args)=>run('systemctl',args);
await sys('daemon-reload');await sys('start',unit);
const mf=await fixture();await mf.migrate('0003_onboarding.sql');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function until(f,limit=90000){const t=Date.now();let err;while(Date.now()-t<limit){try{const v=await f();if(v)return v;}catch(e){err=e;}await sleep(250);}throw err??Error('Timed out waiting for a real state transition');}
const rawList=async()=>JSON.parse((await run(xray,['api','inbounduser','-s='+api,'-tag='+tag])).stdout).users??[];
const e=(await mf.admin('enrollments','POST',{label:'Disposable VPS'})).data,route='enrollments/'+e.id;
await writeFile(work+'/invite',e.secret+'\n',{mode:0o600});
const args=[release+'/install-agent.sh','--bundle-dir',release,'--panel',mf.origin,'--unit',unit,'--code-file',work+'/invite'];
const child=spawn('sh',args,{stdio:['ignore','pipe','pipe']});let logs='';child.stdout.on('data',b=>logs+=b);child.stderr.on('data',b=>logs+=b);
const finished=new Promise(resolve=>child.on('exit',resolve));try{
 const found=await until(async()=>{const x=(await mf.admin(route)).data;return x.descriptor?.api_ok&&x;});
 assert.equal(found.tag,tag);assert.equal(found.client.address,undefined);assert.equal(found.client.port,undefined);
 assert.ok(!JSON.stringify(found).includes(existing));assert.ok(!JSON.stringify(found).includes('local-manual@'));
 const parsed=parseVless('vless://'+existing+'@vpn.example:443?security=tls&type=xhttp&sni=edge.example&path=%2Fexternal&mode=packet-up');
 const v=await mf.admin(route,'PATCH',{revision:found.revision,client:parsed.client,source:'vless'});assert.equal(v.data.status,'ready');
 const approved=await mf.admin(route+'/approve','POST',{revision:v.data.revision});assert.equal(approved.status,200);const id=approved.data.node_id;
 assert.equal(await finished,0,logs.replaceAll(e.secret,'[redacted]'));assert.ok(!logs.includes(e.secret));assert.ok(!logs.includes(existing));
 const env=await readFile('/etc/xrpanel/agent.env','utf8');assert.equal((await stat('/etc/xrpanel/agent.env')).mode&0o777,0o600);
 const seen=await until(async()=>{const n=(await mf.admin('state')).data.nodes.find(n=>n.id===id);return n?.api_ok===1&&n;});assert.equal(seen.client_checked_at,null);
 const user=await mf.admin('users','POST',{name:'Temporary',enabled:true,nodes:[id],expires_at:null});
 assert.equal(user.status,201);const clientSub=(fmt)=>mf.request('/sub/'+user.data.token+'?format='+fmt);
 assert.equal((await clientSub('happ')).status,503);
 const ready=await until(async()=>{const v=await clientSub('onexray');return v.status===200&&v.data[0];});const cid=ready.outbounds[0].settings.vnext[0].users[0].id;
 assert.notEqual(cid,existing);assert.ok((await rawList()).some(u=>u.account?.id===cid));assert.ok((await rawList()).some(u=>u.account?.id===existing));
 const happ=await clientSub('happ');assert.equal(happ.data[0].inbounds[0].protocol,'socks');const native=await fetch(mf.origin+'/sub/'+user.data.token+'?format=happ-native');assert.ok((await native.text()).includes('vless://'+cid+'@vpn.example:443'));
 const direct=(await mf.admin('users/'+user.data.id+'/link')).data.vless;assert.ok(direct[0].url.includes(cid));
 for(const [name,v] of [['one',ready],['happ',happ.data[0]]]){const p=work+'/'+name+'.json';await writeFile(p,JSON.stringify(v),{mode:0o600});await run(xray,['run','-test','-config',p]);}
 await run('sh',args);assert.equal(await readFile('/etc/xrpanel/agent.env','utf8'),env);assert.equal((await mf.admin('state')).data.nodes.length,1);
 const revoked=await mf.admin('users/'+user.data.id,'PATCH',{name:'Temporary',enabled:false,nodes:[id],version:1,expires_at:null});assert.equal(revoked.status,200);
 await until(async()=>!(await rawList()).some(u=>u.account?.id===cid));assert.ok((await rawList()).some(u=>u.account?.id===existing));
 console.log('PASS real systemd install/reinstall; no raw client UUID in descriptor/log; DynamicUser, real Xray HandlerService, ready / subscriptions / revoke / manual account preserved.');
}finally{child.kill();await sys('stop','xrpanel-agent.service').catch(()=>{});await sys('stop',unit).catch(()=>{});await mf.mf.dispose();}
