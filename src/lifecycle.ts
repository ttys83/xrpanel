import { hash, secret, HttpError, type Env } from './security';
const sql=(e:Env,s:string,...a:unknown[])=>e.DB.prepare(s).bind(...a);
const ver=(x:unknown)=>{if(!Number.isSafeInteger(x)||Number(x)<1)throw new HttpError(400,'invalid_input');return Number(x)};
const audit=(e:Env,actor:string,action:string,id:string,guard:string,...args:unknown[])=>sql(e,'INSERT INTO audit(at,actor,action,target) SELECT ?,?,?,? WHERE '+guard,Date.now(),actor,action,id,...args);
const missingRemoved="(reported IS NULL OR reported<>'removed' OR reported_version IS NULL OR reported_version<>desired_version)";
export function finalizeLifecycle(e:Env,nodeId?:string):D1PreparedStatement[]{
 // Retain minimal inactive UUID tombstones with the original identity. Agent 1.2.1
 // rejects snapshots missing any known assignment, including already-removed entries.
 const userGuard="lifecycle='deleting' AND NOT EXISTS(SELECT 1 FROM assignments a WHERE a.user_id=users.id AND "+missingRemoved+")";
 const nodeGuard="lifecycle='retiring' AND NOT EXISTS(SELECT 1 FROM assignments a WHERE a.node_id=nodes.id AND "+missingRemoved+")"+(nodeId?' AND id=?':'');
 const nodeArgs=nodeId?[nodeId]:[];
 return [
  sql(e,"INSERT INTO audit(at,actor,action,target) SELECT ?,'system','user.deleted',id FROM users WHERE "+userGuard,Date.now()),
  sql(e,"UPDATE users SET lifecycle='deleted',name='',enabled=0,expires_at=NULL,route_set_id=NULL,token_hash='deleted:'||id,token_cipher='',deleted_at=? WHERE "+userGuard,Date.now()),
  sql(e,"INSERT INTO audit(at,actor,action,target) SELECT ?,'system','node.retired',id FROM nodes WHERE "+nodeGuard,Date.now(),...nodeArgs),
  // Only a previously observed stats-capable stream can open a late drain.
  sql(e,"INSERT INTO traffic_drains(node_id,old_key_hash,stream_id,max_seq,created_at) SELECT n.id,n.key_hash,h.stream_id,h.traffic_last_seq,? FROM nodes n JOIN node_health h ON h.node_id=n.id WHERE "+nodeGuard.replace(/nodes\.id/g,'n.id').replace(/\bid=\?/g,'n.id=?')+" AND (h.stream_id IS NOT NULL OR (h.agent_version IS NOT NULL AND h.agent_version NOT IN ('1.2.1','1.2.0','1.1.7'))) ON CONFLICT(node_id) DO NOTHING",Date.now(),...nodeArgs),
  sql(e,"UPDATE nodes SET lifecycle='retired',key_hash='retired:'||id,retired_at=?,lifecycle_revision=lifecycle_revision+1 WHERE "+nodeGuard,Date.now(),...nodeArgs),
  sql(e,"UPDATE assignments SET credential='' WHERE credential<>'' AND node_id IN (SELECT id FROM nodes WHERE lifecycle='retired'"+(nodeId?' AND id=?':'')+")",...nodeArgs),
  sql(e,"UPDATE node_enrollments SET attempt_hash=NULL,key_hash=NULL,descriptor=NULL,client='{}',sources='{}',onexray=NULL,happ=NULL WHERE node_id IN (SELECT id FROM nodes WHERE lifecycle='retired'"+(nodeId?' AND id=?':'')+") AND (attempt_hash IS NOT NULL OR key_hash IS NOT NULL OR descriptor IS NOT NULL OR onexray IS NOT NULL OR happ IS NOT NULL)",...nodeArgs),
 ];
}
export async function deactivateOrDelete(e:Env,actor:string,id:string,input:Record<string,unknown>,remove:boolean){
 const version=ver(input.version); if(Object.keys(input).some(k=>k!=='version'))throw new HttpError(400,'invalid_input');
 const u=await sql(e,'SELECT lifecycle,version,enabled FROM users WHERE id=?',id).first<{lifecycle:string,version:number,enabled:number}>();
 if(!u)throw new HttpError(404,'user_missing');
 if(u.lifecycle==='deleted'||u.lifecycle==='deleting') {if(remove)return {id,version:u.version,lifecycle:u.lifecycle};throw new HttpError(409,'user_deleting');}
 if(u.version!==version)throw new HttpError(409,'stale_version');
 if(!u.enabled&&!remove)return {id,version,lifecycle:'active'};
 const guard="EXISTS(SELECT 1 FROM users WHERE id=? AND version=? AND lifecycle='active')";
 const args=[id,version];const next=version+1;
 const r=await e.DB.batch([
  // Frozen inactive rows already confirmed can be kept for delete; active or
  // unresolved entries always require a fresh exact-version acknowledgement.
  sql(e,"UPDATE assignments SET desired_version=max(desired_version+1,?),selected=CASE WHEN ?=1 THEN 0 ELSE selected END WHERE user_id=? AND "+guard+" AND (selected=1 OR "+missingRemoved+")",next,remove?1:0,id,...args),
  sql(e,"UPDATE sync_state SET generation=generation+1 WHERE id=1 AND "+guard,...args),
  audit(e,actor,remove?'user.delete_requested':'user.disabled',id,guard,...args),
  sql(e,"UPDATE users SET enabled=0,version=?,lifecycle=? WHERE id=? AND version=? AND lifecycle='active'",next,remove?'deleting':'active',id,version),
  ...finalizeLifecycle(e)
 ]);
 if(!r[3].meta.changes)throw new HttpError(409,'stale_version');
 const current=await sql(e,'SELECT lifecycle,version FROM users WHERE id=?',id).first();
 return {id,...current};
}
export async function reconnectNode(e:Env,actor:string,id:string,input:Record<string,unknown>){
 const revision=ver(input.revision); if(Object.keys(input).some(k=>k!=='revision'))throw new HttpError(400,'invalid_input');
 const key=secret(), keyHash=await hash(key);
 const guard="EXISTS(SELECT 1 FROM nodes WHERE id=? AND lifecycle_revision=? AND lifecycle IN ('active','reconnecting'))";
 const a=[id,revision];
 const r=await e.DB.batch([
  sql(e,"UPDATE assignments SET desired_version=desired_version+1,reported_version=NULL,reported=NULL,revoke_source=NULL WHERE node_id=? AND "+guard,id,...a),
  sql(e,"DELETE FROM node_health WHERE node_id=? AND "+guard,id,...a),
  sql(e,"UPDATE sync_state SET generation=generation+1 WHERE id=1 AND "+guard,...a),
  audit(e,actor,'node.reconnect_requested',id,guard,...a),
  sql(e,"UPDATE nodes SET key_hash=?,last_seen=NULL,lifecycle='reconnecting',lifecycle_revision=lifecycle_revision+1 WHERE id=? AND lifecycle_revision=? AND lifecycle IN ('active','reconnecting')",keyHash,...a),
 ]);
 if(!r[4].meta.changes)throw new HttpError(409,'stale_version');
 return {id,key,revision:revision+1};
}
export async function retireNode(e:Env,actor:string,id:string,input:Record<string,unknown>){
 const revision=ver(input.revision); if(Object.keys(input).some(k=>k!=='revision'))throw new HttpError(400,'invalid_input');
 const n=await sql(e,'SELECT lifecycle,lifecycle_revision AS revision FROM nodes WHERE id=?',id).first<{lifecycle:string,revision:number}>();
 if(!n)throw new HttpError(404,'node_missing');
 if(n.lifecycle==='retiring'||n.lifecycle==='retired')return {id,...n};
 if(n.revision!==revision)throw new HttpError(409,'stale_version');
 const guard="EXISTS(SELECT 1 FROM nodes WHERE id=? AND lifecycle_revision=? AND lifecycle IN ('active','reconnecting'))";
 const a=[id,revision];
 const r=await e.DB.batch([
  sql(e,"UPDATE assignments SET desired_version=desired_version+1,selected=0 WHERE node_id=? AND "+guard+" AND (selected=1 OR "+missingRemoved+")",id,...a),
  sql(e,"UPDATE sync_state SET generation=generation+1 WHERE id=1 AND "+guard,...a),
  audit(e,actor,'node.retire_requested',id,guard,...a),
  sql(e,"UPDATE nodes SET lifecycle='retiring',lifecycle_revision=lifecycle_revision+1 WHERE id=? AND lifecycle_revision=? AND lifecycle IN ('active','reconnecting')",...a),
  ...finalizeLifecycle(e,id)
 ]);
 if(!r[3].meta.changes)throw new HttpError(409,'stale_version');
 return {id,...await sql(e,'SELECT lifecycle,lifecycle_revision AS revision FROM nodes WHERE id=?',id).first()};
}
export async function archive(e:Env){
 const [users,nodes]=await e.DB.batch([
  e.DB.prepare("SELECT id,deleted_at FROM users WHERE lifecycle='deleted' ORDER BY deleted_at DESC LIMIT 1000"),
  e.DB.prepare("SELECT n.id,n.label,n.retired_at,CASE WHEN d.node_id IS NULL THEN 'none' WHEN d.token_hash IS NULL THEN 'pending_registration' WHEN d.max_seq=(SELECT count(*) FROM traffic_receipts r WHERE r.node_id=d.node_id AND r.stream_id=d.stream_id AND r.seq<=d.max_seq) THEN 'complete' ELSE 'pending_upload' END AS traffic_drain FROM nodes n LEFT JOIN traffic_drains d ON d.node_id=n.id WHERE n.lifecycle='retired' ORDER BY n.retired_at DESC LIMIT 1000")
 ]);
 return {users:users.results,nodes:nodes.results};
}

// The operator separately verifies actual UUID removal on the physical VPS.
// This endpoint requires specific attestation and records a distinct evidence
// source; an offline heartbeat or merely stopping the agent never qualifies.
export async function confirmRetire(e:Env,actor:string,id:string,input:Record<string,unknown>){
 const revision=ver(input.revision);
 if(input.confirmed!==true||input.proof!=='local_revocation_verified'||Object.keys(input).some(k=>!['revision','confirmed','proof'].includes(k)))throw new HttpError(400,'revocation_proof_required');
 const guard="EXISTS(SELECT 1 FROM nodes WHERE id=? AND lifecycle='retiring' AND lifecycle_revision=?)";
 const args=[id,revision];
 const r=await e.DB.batch([
  sql(e,"SELECT 1 WHERE "+guard,...args),
  audit(e,actor,'node.retire_manual_verified',id,guard,...args),
  sql(e,"UPDATE assignments SET reported_version=desired_version,reported='removed',revoke_source='manual' WHERE node_id=? AND selected=0 AND "+guard+" AND "+missingRemoved,id,...args),
  ...finalizeLifecycle(e,id)
 ]);
 if(!r[0].results.length)throw new HttpError(409,'stale_version');
 return {id,...await sql(e,'SELECT lifecycle,lifecycle_revision AS revision FROM nodes WHERE id=?',id).first()};
}
