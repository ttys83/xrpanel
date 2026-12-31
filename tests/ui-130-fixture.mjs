import {fixture,token} from './onboarding-fixture.mjs';
import {writeFile,readdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
const f=await fixture();for(const n of (await readdir('migrations')).sort())if(n>'0002_route_sets.sql')await f.migrate(n);
const model={version:1,transport:'xhttp',address:'vpn.example',port:443,sni:'vpn.example',path:'/test-only-ui'};
const nodes=[];
for(const label of ['Тестовый VPS 1','Тестовый VPS 2']){const r=await f.admin('nodes','POST',{label,inbound:'inside',model});if(r.status!==201)throw Error('fixture node, '+r.status);nodes.push(r.data);}
const user=await f.admin('users','POST',{name:'Тестовый пользователь',enabled:true,expires_at:null,nodes:nodes.map(n=>n.id),route_set_id:null});
if(user.status!==201)throw Error('fixture user: '+JSON.stringify(user));
const disabled=await f.admin('users','POST',{name:'Неактивный тестовый пользователь',enabled:false,expires_at:null,nodes:[],route_set_id:null});
if(disabled.status!==201)throw Error('fixture disabled user');
const hour=3600000, at=Math.floor(Date.now()/hour)*hour-hour;
for(const [i,n] of nodes.entries()){
 const report=await f.request('/api/v1/agent/report','POST',{entries:[{user_id:user.data.id,version:1,status:'ready'}],health:{api_ok:true,inbound:'inside',agent_version:'1.3.0',xray_version:'26.12.22',issue:''}},n.key);
 if(report.status!==200)throw Error('fixture report '+report.status);
 const payload=JSON.stringify({samples:[{user_id:user.data.id,from:at,to:at+hour,upload:1048576*(i+1),download:1048576*(i+1)*2,complete:true,reason:null}]});
 const result=await f.request('/api/v1/agent/traffic','POST',{stream_id:crypto.randomUUID(),seq:1,payload,digest:createHash('sha256').update(payload).digest('hex')},n.key);
 if(result.status!==200)throw Error('fixture traffic '+result.status);
}
const route=await f.admin('routes','POST',{name:'Тестовый маршрут',mode:'exclude',domains:['example.org'],ips:[],geosite:[],geoip:[]});if(route.status!==201)throw Error('fixture route '+route.status);
await writeFile(process.argv[2],f.origin);
await new Promise(r=>process.on('SIGTERM',r));await f.mf.dispose();
