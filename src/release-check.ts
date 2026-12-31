import {type Env} from './security';
export async function xrayRelease(env:Env){
 return await env.DB.prepare("SELECT version,checked_at,issue FROM release_checks WHERE name='xray'").first()??{version:null,checked_at:null,issue:null};
}
export async function checkXrayRelease(env:Env){
 try{
  const r=await fetch('https://api.github.com/repos/XTLS/Xray-core/releases/latest',{headers:{'User-Agent':'xrpanel-release-check'},signal:AbortSignal.timeout(10000)});
  if(!r.ok||Number(r.headers.get('content-length')??0)>524288)throw Error('check_failed');
  const raw=await r.text();if(raw.length>524288)throw Error('check_failed');
  const d=JSON.parse(raw);if(d.prerelease||d.draft||typeof d.tag_name!=='string'||!/^v?\d{1,4}(?:\.\d{1,4}){2,3}$/.test(d.tag_name))throw Error('check_failed');
  await env.DB.prepare("INSERT INTO release_checks(name,version,checked_at,issue) VALUES('xray',?,?,NULL) ON CONFLICT(name) DO UPDATE SET version=excluded.version,checked_at=excluded.checked_at,issue=NULL").bind(d.tag_name.replace(/^v/,''),Date.now()).run();
 }catch{await env.DB.prepare("INSERT INTO release_checks(name,issue) VALUES('xray','check_failed') ON CONFLICT(name) DO UPDATE SET issue='check_failed'").run();}
}
