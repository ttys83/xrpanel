import {assertGeoCategories,bundledGeoCatalog,validateGeoCatalog,type GeoCatalog} from './geodata';
import {HttpError,type Env} from './security';
const sql=(e:Env,s:string,...a:unknown[])=>e.DB.prepare(s).bind(...a);
const latest='https://api.github.com/repos/Loyalsoldier/v2ray-rules-dat/releases/latest';
const api='https://api.github.com/repos/ttys83/xrpanel/releases/tags/geodata-';
const mirror='https://github.com/ttys83/xrpanel/releases/download/geodata-';
type GeoRow={active_version:string|null,previous_version:string|null,available_version:string|null,checked_at:number|null,issue:string|null,activated_at:number|null,verified:number,rollback_ready:number};
export async function activeGeo(e:Env):Promise<GeoCatalog>{
 const row=await sql(e,'SELECT r.manifest,s.active_version,s.activated_at FROM geodata_state s LEFT JOIN geodata_releases r ON r.version=s.active_version WHERE s.id=1').first<{manifest:string|null,active_version:string|null,activated_at:number|null}>();
 if(row?.active_version&&!row.manifest)throw new HttpError(503,'geodata_registry_missing');
 return {...(row?.manifest?validateGeoCatalog(JSON.parse(row.manifest)):bundledGeoCatalog),...(row?.activated_at?{activated_at:row.activated_at}:{})};
}
export async function geoState(e:Env){
 const row=await sql(e,"SELECT s.*,EXISTS(SELECT 1 FROM geodata_releases r WHERE r.version=s.available_version) AS verified,EXISTS(SELECT 1 FROM geodata_releases r WHERE r.version=coalesce(s.active_version,?)) AS rollback_ready FROM geodata_state s WHERE s.id=1",bundledGeoCatalog.version).first<GeoRow>();
 return {active:row?.active_version??bundledGeoCatalog.version,previous:row?.previous_version??null,available:row?.available_version??null,available_verified:Boolean(row?.verified),rollback_ready:Boolean(row?.rollback_ready),checked_at:row?.checked_at??null,issue:row?.issue??null,activated_at:row?.activated_at??null};
}
async function bounded(url:string,max:number,fetcher:typeof fetch){
 const r=await fetcher(url,{headers:{'User-Agent':'xrpanel-geodata','Accept':'*/*'},signal:AbortSignal.timeout(15000)});
 if(!r.ok||!r.body)throw new Error('fetch_failed');
 const rd=r.body.getReader(), chunks:Uint8Array[]=[];let size=0;
 try{for(;;){const {value,done}=await rd.read();if(done)break;size+=value.length;if(size>max)throw new Error('asset_too_large');chunks.push(value);}}finally{await rd.cancel().catch(()=>{});}
 const bytes=new Uint8Array(size);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.length;}return bytes;
}
const decode=(b:Uint8Array)=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));
const digest=async(b:Uint8Array)=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('');

// The expensive full DAT/protobuf and Xray-core checks run in the release
// workflow, before publishing BOTH verified DATs and manifest.json together.
// GitHub immutability and its asset digests bind this small catalog to the
// exact verified bytes. The Worker never fetches or unpacks either DAT.
export async function verifyMirror(version:string,fetcher:typeof fetch=fetch):Promise<GeoCatalog>{
 if(!/^\d{12}$/.test(version))throw new Error('invalid_version');
 const release=decode(await bounded(api+version,256*1024,fetcher));
 if(release.tag_name!=='geodata-'+version||release.immutable!==true||release.draft!==false||release.prerelease!==false||!Array.isArray(release.assets))throw new Error('unverified_release');
 function asset(name:string){
  const found=release.assets.filter((v:Record<string,unknown>)=>v.name===name);
  if(found.length!==1)throw new Error('missing_asset');
  const a=found[0],url=mirror+version+'/'+name;
  if(a.state!=='uploaded'||typeof a.digest!=='string'||!/^sha256:[a-f0-9]{64}$/.test(a.digest)||a.browser_download_url!==url)throw new Error('asset_mismatch');
  return {url,sha256:a.digest.slice(7)};
 }
 const metadata=asset('manifest.json'),geoip=asset('geoip.dat'),geosite=asset('geosite.dat');
 const bytes=await bounded(metadata.url,128*1024,fetcher);
 if(await digest(bytes)!==metadata.sha256)throw new Error('manifest_digest');
 const manifest=validateGeoCatalog(decode(bytes));
 if(manifest.version!==version||manifest.activated_at!==undefined||manifest.geoip.url!==geoip.url||manifest.geosite.url!==geosite.url||manifest.geoip.sha256!==geoip.sha256||manifest.geosite.sha256!==geosite.sha256)throw new Error('manifest_mismatch');
 if(version===bundledGeoCatalog.version){
  // The legacy bundled source tag was mutable. A rollback mirror must
  // contain precisely its pinned bytes/catalog, never a changed source.
  for(const kind of ['geoip','geosite'] as const)if(manifest[kind].sha256!==bundledGeoCatalog[kind].sha256||JSON.stringify(manifest[kind].categories)!==JSON.stringify([...bundledGeoCatalog[kind].categories].sort()))throw new Error('baseline_mismatch');
 }
 return manifest;
}
async function ensureVerified(e:Env,version:string,t:number,fetcher:typeof fetch){
 if(await sql(e,'SELECT 1 FROM geodata_releases WHERE version=?',version).first())return true;
 try{
  const catalog=await verifyMirror(version,fetcher);
  await sql(e,'INSERT INTO geodata_releases(version,manifest,checked_at) VALUES(?,?,?) ON CONFLICT DO NOTHING',version,JSON.stringify(catalog),t).run();
  return true;
 }catch{return false;}
}
export async function checkGeo(e:Env,fetcher:typeof fetch=fetch){
 const t=Date.now();
 let version:string;
 try{
  const release=decode(await bounded(latest,256*1024,fetcher));
  version=release.tag_name;if(typeof version!=='string'||!/^\d{12}$/.test(version)||release.draft||release.prerelease)throw Error('invalid_version');
 }catch{await sql(e,"UPDATE geodata_state SET issue='check_failed' WHERE id=1").run();return geoState(e);}
 const current=await geoState(e);
 const verified=await ensureVerified(e,version,t,fetcher);
 const rollbackReady=current.active===version?verified:await ensureVerified(e,current.active,t,fetcher);
 await sql(e,'UPDATE geodata_state SET available_version=?,checked_at=?,issue=? WHERE id=1',version,t,!verified?'verified_mirror_missing':!rollbackReady?'rollback_mirror_missing':null).run();
 return geoState(e);
}
export async function activateGeo(e:Env,actor:string,input:Record<string,unknown>,rollback=false){
 const state=await geoState(e),target=rollback?state.previous:input.version;
 if(typeof target!=='string'||!/^\d{12}$/.test(target)||(!rollback&&target!==state.available&&target!==state.active))throw new HttpError(409,'geodata_not_verified');
 if(target===state.active)return state;
 const row=await sql(e,'SELECT manifest FROM geodata_releases WHERE version=?',target).first<{manifest:string}>();
 if(!row)throw new HttpError(409,'geodata_not_verified');
 if(!state.rollback_ready)throw new HttpError(409,'geodata_rollback_unavailable');
 const catalog=validateGeoCatalog(JSON.parse(row.manifest));
 const sets=(await sql(e,'SELECT rules FROM route_sets').all<{rules:string}>()).results;
 assertGeoCategories(catalog,sets.map(s=>JSON.parse(s.rules)));
 // Recheck every used category inside the activation transaction (route set
 // creation/edit uses a version compare to avoid a racing activation).
 const guard="coalesce(active_version,?)=? AND EXISTS(SELECT 1 FROM geodata_releases WHERE version=?) AND EXISTS(SELECT 1 FROM geodata_releases WHERE version=?) AND NOT EXISTS(SELECT 1 FROM route_sets r,json_each(r.rules,'$.geosite') q WHERE q.value NOT IN(SELECT value FROM json_each(?))) AND NOT EXISTS(SELECT 1 FROM route_sets r,json_each(r.rules,'$.geoip') q WHERE q.value NOT IN(SELECT value FROM json_each(?)))";
 const args=[bundledGeoCatalog.version,state.active,state.active,target,JSON.stringify(catalog.geosite.categories),JSON.stringify(catalog.geoip.categories)];
 const r=await e.DB.batch([sql(e,"INSERT INTO audit(at,actor,action,target) SELECT ?,?,?,? FROM geodata_state WHERE id=1 AND "+guard,Date.now(),actor,rollback?'geodata.rollback':'geodata.activated',target,...args),sql(e,'UPDATE geodata_state SET previous_version=coalesce(active_version,?),active_version=?,activated_at=max(coalesce(activated_at,0)+1000,?) WHERE id=1 AND '+guard,bundledGeoCatalog.version,target,Date.now(),...args)]);
 if(!r[1].meta.changes)throw new HttpError(409,'geodata_conflict');
 return geoState(e);
}
