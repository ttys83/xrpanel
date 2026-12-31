import {finalizeLifecycle,reconnectNode} from './lifecycle';
import {checkHealth} from './enrollment-model';
import { object, uuidPattern } from './config';
import {normalizeNodeModel,generateNodeProfile, type NodeModel, type LegacyNode} from './node-model';
import {activeGeo} from './geodata-store';
import { happNativeProfile, happVlessLink } from './happ';
import { canRoute, catalog, compileRouting, readRules, readMode, type RoutingRules, type RoutingMode } from './routing';
import { type Env, HttpError, hash, seal, secret, unseal } from './security';

export interface User {
  id: string;
  name: string;
  enabled: number;
  expires_at: number | null;
  version: number;
  route_set_id: string | null;
}

export interface Assignment {
  user_id: string;
  node_id: string;
  selected: number;
  desired_version: number;
  reported_version: number | null;
  reported: 'ready' | 'removed' | 'error' | null;
}

interface RouteSetRow {
  id: string;
  name: string;
  rules: string;
  version: number;
  user_count: number;
  mode: 'exclude'|'selective';
}

function statement(env: Env, sql: string, ...args: unknown[]) {
  return env.DB.prepare(sql).bind(...args);
}

export function stringField(value: unknown, min: number, max: number) {
  if (typeof value !== 'string' || value.trim().length < min || value.trim().length > max || /[\u0000-\u001f]/u.test(value)) {
    throw new HttpError(400, 'invalid_input');
  }
  return value.trim();
}

function event(env: Env, actor: string, action: string, target: string, condition?: User) {
  const predicate = condition ? 'WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND version = ?)' : '';
  return statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? ' + predicate,
    Date.now(), actor, action, target, ...(condition ? [condition.id, condition.version] : []));
}

export async function overview(env: Env) {
  const [nodes, users, assignments, audit, routeSets] = await env.DB.batch([
    env.DB.prepare('SELECT n.id,n.label,n.inbound,n.transport,n.last_seen,h.api_ok,h.checked_at,h.issue,h.agent_version,h.xray_version,h.client_checked_at,n.lifecycle,n.lifecycle_revision AS revision,h.nginx_version,h.stats_ok,h.stats_issue,h.stats_checked_at,h.traffic_queue,h.traffic_gap,h.tls_ok,h.dns_ok,h.cert_expires_at,h.local_transport_ok,h.profile_match FROM nodes n LEFT JOIN node_health h ON h.node_id=n.id WHERE n.lifecycle<>\'retired\' ORDER BY n.label'),
    env.DB.prepare("SELECT u.id,u.name,u.enabled,u.expires_at,u.version,u.route_set_id,u.lifecycle,CAST(t.upload AS TEXT) AS traffic_up,CAST(t.download AS TEXT) AS traffic_down,t.partial AS traffic_partial,t.covered AS traffic_covered,t.as_of AS traffic_as_of,(SELECT count(*) FROM assignments a WHERE a.user_id=u.id) AS traffic_pairs FROM users u LEFT JOIN traffic_summary t ON t.user_id=u.id WHERE u.lifecycle<>'deleted' ORDER BY u.name,u.id"),
    env.DB.prepare("SELECT a.user_id,a.node_id,a.selected,a.desired_version,a.reported_version,a.reported,a.revoke_source,CASE WHEN a.selected=1 AND u.lifecycle='active' AND u.enabled=1 AND (u.expires_at IS NULL OR u.expires_at>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)) AND n.lifecycle IN ('active','reconnecting') THEN 'not_requested' WHEN a.reported_version=a.desired_version AND a.reported='removed' THEN 'confirmed' WHEN a.reported_version=a.desired_version AND a.reported='error' THEN 'error' ELSE 'pending' END AS revocation FROM assignments a JOIN users u ON u.id=a.user_id JOIN nodes n ON n.id=a.node_id WHERE u.lifecycle<>'deleted' AND n.lifecycle<>'retired'"),
    env.DB.prepare('SELECT at,actor,action,target FROM audit ORDER BY id DESC LIMIT 50'),
    env.DB.prepare('SELECT r.*, (SELECT count(*) FROM users u WHERE u.route_set_id=r.id) AS user_count FROM route_sets r ORDER BY name,id'),
  ]);
  return {
    nodes: nodes.results, users: (users.results as Array<Record<string,unknown>>).map(({traffic_up,traffic_down,traffic_partial,traffic_covered,traffic_as_of,traffic_pairs,...user})=>({...user,traffic_30d:{upload:traffic_up===null?null:Number(traffic_up)<=Number.MAX_SAFE_INTEGER?Number(traffic_up):traffic_up,download:traffic_down===null?null:Number(traffic_down)<=Number.MAX_SAFE_INTEGER?Number(traffic_down):traffic_down,as_of:traffic_as_of,status:traffic_as_of===null?'no_data':traffic_partial||Number(traffic_covered)<Number(traffic_pairs)*30*86400000?'partial':'complete'}})), assignments: assignments.results, audit: audit.results,
    routeSets: (routeSets.results as RouteSetRow[]).map(({ rules, ...set }) => ({ ...set, rules: JSON.parse(rules) as RoutingRules })),
  };
}

export async function saveRouteSet(env: Env, actor: string, input: Record<string, unknown>, id?: string) {
  const name = stringField(input.name, 1, 80);
  const mode=readMode(input.mode??'exclude'),geo=await activeGeo(env);
  const rules = JSON.stringify(readRules(input,geo,mode));
  const setId = id ?? crypto.randomUUID();
  const expected = input.version;
  if (id && (!Number.isSafeInteger(expected) || Number(expected) < 1)) throw new HttpError(400, 'invalid_input');

  const available = 'NOT EXISTS (SELECT 1 FROM route_sets WHERE name=? AND id!=?) AND (SELECT coalesce(active_version,?) FROM geodata_state WHERE id=1)=?';
  const geoArgs=[(await import('./geodata')).bundledGeoCatalog.version,geo.version];
  const current = 'EXISTS (SELECT 1 FROM route_sets WHERE id=? AND version=?)';
  const update = id
    ? statement(env, 'UPDATE route_sets SET name=?,rules=?,mode=?,version=version+1 WHERE id=? AND version=? AND ' + available,
      name, rules, mode, id, expected, name, setId,...geoArgs)
    : statement(env, 'INSERT INTO route_sets (id,name,rules,mode) SELECT ?,?,?,? WHERE ' + available,
      setId, name, rules,mode, name, setId,...geoArgs);
  const [, result] = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? WHERE ' + available
      + (id ? ' AND ' + current : ''),
    Date.now(), actor, id ? 'route_set.updated' : 'route_set.created', name, name, setId,...geoArgs, ...(id ? [id, expected] : [])),
    update,
  ]);
  if (!result.meta.changes) {
    if (id) {
      const currentVersion = await statement(env, 'SELECT version FROM route_sets WHERE id=?', id).first<number>('version');
      if (currentVersion === null) throw new HttpError(404, 'route_set_missing');
      if (currentVersion !== expected) throw new HttpError(409, 'stale_version');
    }
    throw new HttpError(409, 'route_set_name_exists');
  }
  return { id: setId, version: id ? Number(expected) + 1 : 1 };
}

export async function deleteRouteSet(env: Env, actor: string, id: string, expected: unknown) {
  if (!Number.isSafeInteger(expected) || Number(expected) < 1) throw new HttpError(400, 'invalid_input');
  const condition = 'id=? AND version=? AND NOT EXISTS (SELECT 1 FROM users WHERE route_set_id=?)';
  const results = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,name FROM route_sets WHERE ' + condition,
      Date.now(), actor, 'route_set.deleted', id, expected, id),
    statement(env, 'DELETE FROM route_sets WHERE ' + condition, id, expected, id),
  ]);
  if (results[1].meta.changes) return { id };
  const version = await statement(env, 'SELECT version FROM route_sets WHERE id=?', id).first<number>('version');
  if (version === null) throw new HttpError(404, 'route_set_missing');
  if (version !== expected) throw new HttpError(409, 'stale_version');
  throw new HttpError(409, 'route_set_in_use');
}

export async function previewRouteSet(env: Env, input: Record<string, unknown>) {
  if (typeof input.node_id !== 'string' || !uuidPattern.test(input.node_id)) throw new HttpError(400, 'invalid_nodes');
  const node = await statement(env,"SELECT model,label FROM nodes WHERE id=? AND lifecycle<>'retired'",input.node_id).first<{model:string|null,label:string}>();
  if(!node)throw new HttpError(404,'node_missing');
  if(!node.model)throw new HttpError(409,'node_model_missing');
  if(input.format!=='happ'&&input.format!=='happ-native'&&input.format!=='onexray')throw new HttpError(400,'invalid_format');
  const geo=await activeGeo(env),mode=readMode(input.mode??'exclude'),rules=readRules(input,geo,mode);
  const profile=generateNodeProfile(JSON.parse(node.model),input.format==='onexray'?'onexray':'happ','{{UUID}}',node.label);
  if(!canRoute(JSON.stringify(profile)))throw new HttpError(409,'routing_conflict');
  const geodata_version=rules.geosite.length||rules.geoip.length?geo.version:null;
  if(input.format==='happ-native')return {routing_profile:happNativeProfile(rules,mode,geo),geodata_version};
  const {defaultTag,proxyTag,directTag,routing,inbounds}=compileRouting(profile,rules,input.format==='onexray'?'tun':undefined,mode);
  return {default_outbound:defaultTag,proxy_outbound:proxyTag,direct_outbound:directTag,routing,inbounds:inbounds?.map(({tag,protocol,sniffing})=>({tag,protocol,sniffing}))??[],geodata_version};
}
export function normalizedModel(raw:unknown):NodeModel{
 try{return normalizeNodeModel(raw)}catch{throw new HttpError(400,'invalid_node_model')}
}
function mirrors(model:NodeModel,label:string){
 return {one:JSON.stringify(generateNodeProfile(model,'onexray','{{UUID}}',label)),happ:JSON.stringify(generateNodeProfile(model,'happ','{{UUID}}',label))};
}
export async function addNode(env:Env,actor:string,input:Record<string,unknown>){
 const label=stringField(input.label,1,60),inbound=stringField(input.inbound,1,100);
 const model=normalizedModel(input.model),{one,happ}=mirrors(model,label);
 const key=secret(),id=crypto.randomUUID(),keyHash=await hash(key);
 const r=await env.DB.batch([
  statement(env,'INSERT INTO audit(at,actor,action,target) SELECT ?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM nodes WHERE label=?)',Date.now(),actor,'node.created',id,label),
  statement(env,"INSERT INTO nodes(id,label,inbound,transport,flow,onexray,happ,key_hash,model) VALUES (?,?,?,'xhttp','',?,?,?,?) ON CONFLICT(label) DO NOTHING",id,label,inbound,one,happ,keyHash,JSON.stringify(model))
 ]);
 if(!r[1].meta.changes)throw new HttpError(409,'node_exists');
 return {id,key};
}

export async function renameNode(env: Env, actor: string, id: string, input: Record<string, unknown>) {
  const label = stringField(input.label, 1, 60);
  const condition = "id=? AND label<>? AND lifecycle IN ('active','reconnecting') AND NOT EXISTS (SELECT 1 FROM nodes WHERE label=?)";
  const params = [id, label, label];
  const [, , current] = await env.DB.batch<{ label: string }>([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? FROM nodes WHERE ' + condition,
      Date.now(), actor, 'node.renamed', label, ...params),
    statement(env, 'UPDATE nodes SET label=? WHERE ' + condition, label, ...params),
    statement(env, 'SELECT label FROM nodes WHERE id=?', id),
  ]);
  const node = current.results[0];
  if (!node) throw new HttpError(404, 'node_missing');
  if (node.label !== label) throw new HttpError(409, 'node_exists');
  return { id, label };
}

interface NodeConfigRow extends LegacyNode {model:string|null}
async function nodeConfigRow(env:Env,id:string){
 const row=await statement(env,"SELECT id,label,inbound,transport,flow,onexray,happ,model FROM nodes WHERE id=? AND lifecycle IN ('active','reconnecting')",id).first<NodeConfigRow>();
 if(!row)throw new HttpError(404,'node_missing');
 return row;
}
function nodeRevision(row:NodeConfigRow){return hash(JSON.stringify([row.id,row.label,row.inbound,row.transport,row.flow,row.model,row.onexray,row.happ]));}
export async function getNodeConfig(env:Env,id:string){
 const row=await nodeConfigRow(env,id);
 if(!row.model)throw new HttpError(409,'node_model_missing');
 return {id,label:row.label,inbound:row.inbound,model:JSON.parse(row.model),revision:await nodeRevision(row)};
}
export async function updateNodeConfig(env:Env,actor:string,id:string,input:Record<string,unknown>){
 const current=await nodeConfigRow(env,id);
 if(input.revision!==await nodeRevision(current))throw new HttpError(409,'stale_version');
 const label=stringField(input.label,1,60),inbound=stringField(input.inbound,1,100),model=normalizedModel(input.model);
 if(inbound!==current.inbound||current.flow!=='')throw new HttpError(409,'node_agent_config_locked');
 const {one,happ}=mirrors(model,label),next={...current,label,model:JSON.stringify(model),onexray:one,happ,transport:'xhttp',flow:''};
 const revision=await nodeRevision(next);
 if(revision===input.revision)return {id,label,revision};
 const old=current.model?normalizedModel(JSON.parse(current.model)):null;
 // A previously copied direct URL cannot be repaired through subscription refresh.
 if(old&&['address','port','sni','path','host'].some(k=>old[k as keyof NodeModel]!==model[k as keyof NodeModel])&&input.old_entry_verified!==true&&await statement(env,'SELECT 1 FROM assignments WHERE node_id=? LIMIT 1',id).first())throw new HttpError(409,'old_endpoint_unverified');
 const condition="id=? AND label=? AND inbound=? AND transport=? AND flow=? AND onexray=? AND happ=? AND model IS ? AND lifecycle IN ('active','reconnecting') AND NOT EXISTS(SELECT 1 FROM nodes other WHERE other.label=? AND other.id<>?)"+(!canRoute(one)||!canRoute(happ)?" AND NOT EXISTS(SELECT 1 FROM assignments a JOIN users u ON u.id=a.user_id WHERE a.node_id=nodes.id AND a.selected=1 AND u.route_set_id IS NOT NULL)":"");
 const args=[id,current.label,current.inbound,current.transport,current.flow,current.onexray,current.happ,current.model,label,id];
 const r=await env.DB.batch([
  statement(env,"INSERT INTO audit(at,actor,action,target) SELECT ?,?,'node.config_updated',id FROM nodes WHERE "+condition,Date.now(),actor,...args),
  statement(env,'UPDATE nodes SET label=?,model=?,onexray=?,happ=? WHERE '+condition,label,next.model,one,happ,...args)
 ]);
 if(!r[1].meta.changes)throw new HttpError(409,'stale_version');
 return {id,label,revision};
}
export async function rotateNodeKey(env: Env, actor: string, id: string) {
  const n=await statement(env,'SELECT lifecycle_revision AS revision FROM nodes WHERE id=?',id).first<{revision:number}>();
  if(!n)throw new HttpError(404,'node_missing');
  return reconnectNode(env,actor,id,n);
}

async function userInput(env: Env, input: Record<string, unknown>, existingRouteSet: string | null = null) {
  const name = stringField(input.name, 1, 100);
  const expires = input.expires_at;
  if (expires !== null && (typeof expires !== 'number' || !Number.isSafeInteger(expires) || expires < 0 || expires > 4102444800000)) {
    throw new HttpError(400, 'invalid_expiry');
  }
  if (typeof input.enabled !== 'boolean') throw new HttpError(400, 'invalid_input');
  if (!Array.isArray(input.nodes) || input.nodes.length > 16 || input.nodes.some(id => typeof id !== 'string' || !uuidPattern.test(id))) {
    throw new HttpError(400, 'invalid_nodes');
  }
  const ids = [...new Set<string>(input.nodes)];
  const selected = JSON.stringify(ids);
  const routeSetId = input.route_set_id === undefined ? existingRouteSet : input.route_set_id;
  if (routeSetId !== null && (typeof routeSetId !== 'string' || !uuidPattern.test(routeSetId))) {
    throw new HttpError(400, 'invalid_route_set');
  }
  const nodes = await statement(env, 'SELECT model FROM nodes WHERE lifecycle IN (\'active\',\'reconnecting\') AND id IN (SELECT value FROM json_each(?))', selected)
    .all<{model:string|null}>();
  if (nodes.results.length !== ids.length) throw new HttpError(400, 'invalid_nodes');
  if (routeSetId !== null) {
    if (!await statement(env, 'SELECT 1 FROM route_sets WHERE id=?', routeSetId).first()) {
      throw new HttpError(404, 'route_set_missing');
    }
    if (nodes.results.some(node => !node.model || ['onexray','happ'].some(f=>!canRoute(JSON.stringify(generateNodeProfile(JSON.parse(node.model!),f as 'onexray'|'happ','{{UUID}}','')))))) {
      throw new HttpError(409, 'routing_conflict');
    }
  }
  return { name, expires: expires as number | null, enabled: Number(input.enabled), ids, selected, routeSetId };
}

async function writeUser(env: Env, routeSetId: string | null, statements: D1PreparedStatement[]) {
  try {
    return await env.DB.batch(statements);
  } catch (error) {
    // A concurrent deletion can win before this assignment reaches D1.
    if (routeSetId && error instanceof Error && error.message.includes('FOREIGN KEY constraint failed')) {
      throw new HttpError(409, 'route_set_missing');
    }
    throw error;
  }
}

export async function addUser(env: Env, actor: string, input: Record<string, unknown>) {
  const { name, expires, enabled, ids, selected, routeSetId } = await userInput(env, input);
  const id = crypto.randomUUID();
  const token = secret();
  const [tokenHash, tokenCipher, credentials] = await Promise.all([
    hash(token), seal(env, 'token:' + id, token),
    Promise.all(ids.map(node => seal(env, 'credential:' + id + ':' + node, crypto.randomUUID()))),
  ]);
  const created=await writeUser(env, routeSetId, [
    statement(env, "INSERT INTO users (id,name,enabled,expires_at,token_hash,token_cipher,route_set_id) SELECT ?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM json_each(?) j WHERE NOT EXISTS(SELECT 1 FROM nodes n WHERE n.id=j.value AND n.lifecycle IN ('active','reconnecting')))",
      id, name, enabled, expires, tokenHash, tokenCipher, routeSetId,selected),
    ...ids.map((node, i) => statement(env,
      'INSERT INTO assignments (user_id,node_id,selected,credential,desired_version) VALUES (?,?,1,?,1)',
      id, node, credentials[i])),
    env.DB.prepare('UPDATE sync_state SET generation=generation+1 WHERE id=1'),
    event(env, actor, 'user.created', id),
  ]);
  if(!created[0].meta.changes)throw new HttpError(409,'invalid_nodes');
  return { id, token };
}

async function getUser(env: Env, id: string) {
  const user = await statement(env, "SELECT id,name,enabled,expires_at,version,route_set_id FROM users WHERE id=? AND lifecycle='active'", id).first<User>();
  if (!user) throw new HttpError(404, 'user_missing');
  return user;
}

export async function updateUser(env: Env, actor: string, id: string, input: Record<string, unknown>) {
  const user = await getUser(env, id);
  if (user.version !== input.version) throw new HttpError(409, 'stale_version');
  const { name, expires, enabled, ids, selected, routeSetId } = await userInput(env, input, user.route_set_id);
  const next = user.version + 1;
  const entitlementChanged = Number(enabled !== user.enabled || expires !== user.expires_at);
  const credentials = await Promise.all(ids.map(node => seal(env, 'credential:' + id + ':' + node, crypto.randomUUID())));
  const guard = "EXISTS (SELECT 1 FROM users WHERE id=? AND version=? AND lifecycle='active') AND NOT EXISTS (SELECT 1 FROM json_each(?) j WHERE NOT EXISTS(SELECT 1 FROM nodes n WHERE n.id=j.value AND n.lifecycle IN ('active','reconnecting')))";
  const statements = [
    statement(env,'UPDATE sync_state SET generation=generation+1 WHERE id=1 AND '+guard+' AND (?=1 OR EXISTS(SELECT 1 FROM assignments WHERE user_id=? AND selected<>(node_id IN (SELECT value FROM json_each(?)))) OR EXISTS(SELECT 1 FROM json_each(?) j WHERE NOT EXISTS(SELECT 1 FROM assignments a WHERE a.user_id=? AND a.node_id=j.value)))',id,user.version,selected,entitlementChanged,id,selected,selected,id),
    statement(env, 'UPDATE assignments SET selected=(node_id IN (SELECT value FROM json_each(?))), desired_version=max(desired_version+1,?) '
      + 'WHERE user_id=? AND (selected != (node_id IN (SELECT value FROM json_each(?))) OR (selected=1 AND ?=1)) AND ' + guard,
      selected, next, id, selected, entitlementChanged, id, user.version,selected),
    ...ids.map((node, i) => statement(env,
      'INSERT INTO assignments (user_id,node_id,selected,credential,desired_version) '
      + 'SELECT ?,?,1,?,? WHERE ' + guard + ' ON CONFLICT(user_id,node_id) DO NOTHING',
      id, node, credentials[i], next, id, user.version,selected)),
    statement(env,'INSERT INTO audit(at,actor,action,target) SELECT ?,?,?,? WHERE '+guard,Date.now(),actor,enabled===user.enabled?'user.updated':enabled?'user.enabled':'user.disabled',id,id,user.version,selected),
    statement(env, 'UPDATE users SET name=?,enabled=?,expires_at=?,version=?,route_set_id=? WHERE id=? AND '+guard,
      name, enabled, expires, next, routeSetId, id,id,user.version,selected),
  ];
  const result = await writeUser(env, routeSetId, statements);
  if (!result[result.length - 1].meta.changes) throw new HttpError(409, 'stale_version');
  return { id, version: next };
}

export async function subscriptionToken(env: Env, actor: string, id: string, rotate: boolean) {
  if (!rotate) {
    const row = await statement(env, "SELECT token_cipher FROM users WHERE id=? AND lifecycle='active'", id).first<{ token_cipher: string }>();
    if (!row) throw new HttpError(404, 'user_missing');
    return { token: await unseal(env, 'token:' + id, row.token_cipher) };
  }
  const token = secret();
  const result = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,id FROM users WHERE id=? AND lifecycle=\'active\'', Date.now(), actor, 'user.link_rotated', id),
    statement(env, "UPDATE users SET token_hash=?,token_cipher=? WHERE id=? AND lifecycle='active'",
      await hash(token), await seal(env, 'token:' + id, token), id),
  ]);
  if (!result[1].meta.changes) throw new HttpError(404, 'user_missing');
  return { token };
}

async function profileRows(env: Env, user: { token: string } | { id: string }, format: string, now: number) {
  const byToken = 'token' in user;
  const identity = byToken ? await hash(user.token) : user.id;
  // A single statement reads authorization and the profiles from the same database snapshot.
  const result = await statement(env,
    'SELECT u.id AS user_id,u.expires_at,n.id AS node_id,n.label,n.model,a.credential,r.rules AS route_rules,r.mode AS route_mode,g.manifest AS geo_manifest,gs.activated_at AS geo_activated_at,gs.active_version AS geo_active_version FROM users u '
    + 'LEFT JOIN route_sets r ON r.id=u.route_set_id LEFT JOIN geodata_state gs ON gs.id=1 LEFT JOIN geodata_releases g ON g.version=gs.active_version '
    + 'LEFT JOIN (assignments a JOIN nodes n ON n.id=a.node_id) ON a.user_id=u.id '
    + "AND n.lifecycle='active' AND a.selected=1 AND a.reported_version=a.desired_version AND a.reported='ready' "
    + `WHERE ${byToken ? 'u.token_hash' : 'u.id'}=? AND u.lifecycle='active' AND u.enabled=1 AND (u.expires_at IS NULL OR u.expires_at>?) ORDER BY n.label`,
    identity, now).all<{ user_id: string; node_id: string | null; label: string; model: string|null; route_mode: RoutingMode|null; geo_manifest:string|null;geo_activated_at:number|null;geo_active_version:string|null;
      credential: string; route_rules: string | null; expires_at: number | null }>();
  if (byToken && !result.results.length) throw new HttpError(404, 'subscription_missing');
  return result.results.filter(row => row.node_id !== null);
}

export function subscriptionRows(env: Env, token: string, format: string, now: number) {
  return profileRows(env, { token }, format, now);
}

export function userLinkRows(env: Env, id: string, now: number) {
  return profileRows(env, { id }, 'onexray', now);
}

export async function nodeIdentity(env: Env, authorization: string | null) {
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization ?? '');
  if (!match) throw new HttpError(401, 'agent_unauthorized');
  const keyHash = await hash(match[1]);
  const node = await statement(env, "SELECT id,inbound,flow,lifecycle FROM nodes WHERE key_hash=? AND lifecycle<>'retired'", keyHash)
    .first<{ id: string; inbound: string; flow: string; lifecycle:string }>();
  if (!node) throw new HttpError(401, 'agent_unauthorized');
  return { ...node, keyHash };
}

export async function snapshot(env: Env, node: Awaited<ReturnType<typeof nodeIdentity>>) {
  const [state, { results }] = await env.DB.batch<{ generation: number; lifecycle:string; model:string|null } & Assignment & {
    enabled: number; expires_at: number | null; credential: string;
  }>([
    statement(env, 'SELECT generation,n.lifecycle,n.model FROM sync_state JOIN nodes n ON n.id=? AND n.key_hash=? WHERE sync_state.id=1', node.id, node.keyHash),
    statement(env, 'SELECT a.*,u.enabled,u.expires_at FROM assignments a JOIN users u ON a.user_id=u.id '
      + 'JOIN nodes n ON a.node_id=n.id WHERE a.node_id=? AND n.key_hash=? ORDER BY a.user_id', node.id, node.keyHash),
  ]);
  if (!state.results[0]) throw new HttpError(401, 'agent_unauthorized');
  return {
    node_id: node.id, inbound: node.inbound, flow: node.flow, generation: state.results[0].generation,lifecycle:state.results[0].lifecycle,...(state.results[0].model?{node_model:JSON.parse(state.results[0].model)}:{}),
    entries: await Promise.all(results.map(async row => ({
      user_id: row.user_id, version: row.desired_version, active: Boolean(row.enabled && row.selected),
      expires_at: row.expires_at, reported: row.reported_version === row.desired_version ? row.reported : null,
      uuid: await unseal(env, 'credential:' + row.user_id + ':' + node.id, row.credential),
    }))),
  };
}

export async function report(env: Env, node: Awaited<ReturnType<typeof nodeIdentity>>, input: Record<string, unknown>) {
  if (!Array.isArray(input.entries) || input.entries.length > 25) throw new HttpError(400, 'invalid_report');
  const now = Date.now();
  const rawHealth=input.health as Record<string,unknown>|undefined;
  const legacyHealth=rawHealth&&typeof rawHealth==='object'?Object.fromEntries(['api_ok','inbound','agent_version','xray_version','issue'].filter(k=>k in rawHealth).map(k=>[k,rawHealth[k]])):input.health;
  const health=input.health===undefined?null:checkHealth(legacyHealth,node.inbound);
  const extra=rawHealth&&typeof rawHealth==='object'?rawHealth:{};
  const nv=typeof extra.nginx_version==='string'&&/^(?:|unknown|v?\d{1,4}(?:\.\d{1,4}){1,3})$/.test(extra.nginx_version)?extra.nginx_version:null;
  const statsOK=typeof extra.stats_ok==='boolean'?Number(extra.stats_ok):null;
  const statsIssue=typeof extra.stats_issue==='string'&&/^[a-z0-9_]{0,64}$/.test(extra.stats_issue)?extra.stats_issue:null;
  const stamp=(x:unknown)=>Number.isSafeInteger(x)&&Number(x)>0&&Number(x)<=now+300000?Number(x):null;
  const count=(x:unknown)=>Number.isSafeInteger(x)&&Number(x)>=0?Number(x):null;
  const bool=(x:unknown)=>typeof x==='boolean'?Number(x):null;
  const cert=Number.isSafeInteger(extra.cert_expires_at)&&Number(extra.cert_expires_at)>0&&Number(extra.cert_expires_at)<4102444800000?Number(extra.cert_expires_at):null;
  const stream=typeof extra.stream_id==='string'&&uuidPattern.test(extra.stream_id)?extra.stream_id:null;
  const statements = input.entries.map(value => {
    if (!value || typeof value !== 'object' || !uuidPattern.test(String(value.user_id))
      || !Number.isSafeInteger(value.version) || value.version < 1
      || !['ready', 'removed', 'error'].includes(value.status)) throw new HttpError(400, 'invalid_report');
    return statement(env, 'UPDATE assignments AS a SET reported_version=desired_version,reported=?,revoke_source=CASE WHEN ?=\'removed\' THEN \'agent\' ELSE NULL END '
      + 'WHERE node_id=? AND user_id=? AND desired_version=? '
      + 'AND EXISTS (SELECT 1 FROM nodes WHERE id=? AND key_hash=?) '
      + "AND (?='error' OR (?='ready')=(a.selected=1 AND EXISTS "
      + '(SELECT 1 FROM users u WHERE u.id=a.user_id AND enabled=1 AND (expires_at IS NULL OR expires_at>?))))',
      value.status,value.status, node.id, value.user_id, value.version, node.id, node.keyHash, value.status, value.status, now);
  });
  const result = await env.DB.batch([
    statement(env, 'UPDATE nodes SET last_seen=? WHERE id=? AND key_hash=?', now, node.id, node.keyHash),
    ...statements,
    statement(env,"UPDATE node_enrollments SET status='connected',connected_at=?,revision=revision+1 WHERE node_id=? AND status='approved' AND EXISTS(SELECT 1 FROM nodes WHERE id=? AND key_hash=?)",now,node.id,node.id,node.keyHash),
    ...(health?[statement(env,"INSERT INTO node_health(node_id,api_ok,checked_at,issue,agent_version,xray_version,nginx_version,stats_ok,stats_issue,stats_checked_at,traffic_queue,traffic_gap,stream_id,traffic_last_seq,tls_ok,dns_ok,cert_expires_at,local_transport_ok,profile_match) SELECT id,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? FROM nodes WHERE id=? AND key_hash=? ON CONFLICT(node_id) DO UPDATE SET api_ok=excluded.api_ok,checked_at=excluded.checked_at,issue=excluded.issue,agent_version=excluded.agent_version,xray_version=excluded.xray_version,nginx_version=excluded.nginx_version,stats_ok=excluded.stats_ok,stats_issue=excluded.stats_issue,stats_checked_at=excluded.stats_checked_at,traffic_queue=excluded.traffic_queue,traffic_gap=excluded.traffic_gap,stream_id=excluded.stream_id,traffic_last_seq=excluded.traffic_last_seq,tls_ok=excluded.tls_ok,dns_ok=excluded.dns_ok,cert_expires_at=excluded.cert_expires_at,local_transport_ok=excluded.local_transport_ok,profile_match=excluded.profile_match",health.api_ok?1:0,stamp(extra.checked_at)??now,health.issue,health.agent_version,health.xray_version,nv,statsOK,statsIssue,stamp(extra.stats_checked_at),count(extra.traffic_queue),typeof extra.traffic_gap==='boolean'?Number(extra.traffic_gap):count(extra.traffic_gap),stream,count(extra.traffic_last_seq),bool(extra.tls_ok),bool(extra.dns_ok),cert,bool(extra.local_transport_ok),bool(extra.profile_match),node.id,node.keyHash)]:[]),
    statement(env,"UPDATE nodes SET lifecycle='active' WHERE id=? AND key_hash=? AND lifecycle='reconnecting' AND NOT EXISTS(SELECT 1 FROM assignments WHERE node_id=nodes.id AND (reported_version IS NULL OR reported_version<>desired_version OR reported IS NULL OR reported='error'))",node.id,node.keyHash),
    ...finalizeLifecycle(env,node.id),
  ]);
  if (!result[0].meta.changes) throw new HttpError(401, 'agent_unauthorized');
  return { applied: result.slice(1,1+statements.length).map(row => Boolean(row.meta.changes)) };
}
