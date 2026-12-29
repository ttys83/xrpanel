import {checkHealth} from './enrollment-model';
import { object, templates, uuidPattern } from './config';
import { happNativeProfile, happVlessLink } from './happ';
import { canRoute, catalog, compileRouting, readRules, type RoutingRules } from './routing';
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
    env.DB.prepare('SELECT n.id,n.label,n.inbound,n.transport,n.last_seen,h.api_ok,h.checked_at,h.issue,h.agent_version,h.xray_version,h.client_checked_at FROM nodes n LEFT JOIN node_health h ON h.node_id=n.id ORDER BY n.label'),
    env.DB.prepare('SELECT id,name,enabled,expires_at,version,route_set_id FROM users ORDER BY name,id'),
    env.DB.prepare('SELECT user_id,node_id,selected,desired_version,reported_version,reported FROM assignments'),
    env.DB.prepare('SELECT at,actor,action,target FROM audit ORDER BY id DESC LIMIT 50'),
    env.DB.prepare('SELECT r.*, (SELECT count(*) FROM users u WHERE u.route_set_id=r.id) AS user_count FROM route_sets r ORDER BY name,id'),
  ]);
  return {
    nodes: nodes.results, users: users.results, assignments: assignments.results, audit: audit.results,
    routeSets: (routeSets.results as RouteSetRow[]).map(({ rules, ...set }) => ({ ...set, rules: JSON.parse(rules) as RoutingRules })),
  };
}

export async function saveRouteSet(env: Env, actor: string, input: Record<string, unknown>, id?: string) {
  const name = stringField(input.name, 1, 80);
  const rules = JSON.stringify(readRules(input));
  const setId = id ?? crypto.randomUUID();
  const expected = input.version;
  if (id && (!Number.isSafeInteger(expected) || Number(expected) < 1)) throw new HttpError(400, 'invalid_input');

  const available = 'NOT EXISTS (SELECT 1 FROM route_sets WHERE name=? AND id!=?)';
  const current = 'EXISTS (SELECT 1 FROM route_sets WHERE id=? AND version=?)';
  const update = id
    ? statement(env, 'UPDATE route_sets SET name=?,rules=?,version=version+1 WHERE id=? AND version=? AND ' + available,
      name, rules, id, expected, name, setId)
    : statement(env, 'INSERT INTO route_sets (id,name,rules) SELECT ?,?,? WHERE ' + available,
      setId, name, rules, name, setId);
  const [, result] = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? WHERE ' + available
      + (id ? ' AND ' + current : ''),
    Date.now(), actor, id ? 'route_set.updated' : 'route_set.created', name, name, setId, ...(id ? [id, expected] : [])),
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
  const node = await statement(env, 'SELECT onexray,happ FROM nodes WHERE id=?', input.node_id)
    .first<{ onexray: string; happ: string }>();
  if (!node) throw new HttpError(404, 'node_missing');
  if (input.format !== 'happ' && input.format !== 'happ-native' && input.format !== 'onexray') throw new HttpError(400, 'invalid_format');
  const template = node[input.format === 'onexray' ? 'onexray' : 'happ'];
  if (!canRoute(template)) throw new HttpError(409, 'routing_conflict');
  const rules = readRules(input);
  const profile = object(JSON.parse(template));
  const geodata_version = rules.geosite.length || rules.geoip.length ? catalog().version : null;
  if (input.format === 'happ-native') {
    if (!happVlessLink(profile)) throw new HttpError(422, 'happ_native_use_json');
    return { routing_profile: happNativeProfile(rules), geodata_version };
  }
  const { proxyTag, directTag, routing, inbounds } = compileRouting(
    profile, rules, input.format === 'onexray' ? 'tun' : undefined,
  );
  return { default_outbound: proxyTag, direct_outbound: directTag, routing,
    inbounds: inbounds?.map(({ tag, protocol, sniffing }) => ({ tag, protocol, sniffing })) ?? [],
    geodata_version };
}

export async function addNode(env: Env, actor: string, input: Record<string, unknown>) {
  const label = stringField(input.label, 1, 60);
  const inbound = stringField(input.inbound, 1, 100);
  if (input.transport !== 'reality' && input.transport !== 'xhttp') throw new HttpError(400, 'invalid_transport');
  const { one, happ, flow } = templates(input.onexray, input.happ, input.transport);
  const key = secret();
  const id = crypto.randomUUID();
  const keyHash = await hash(key);
  const result = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM nodes WHERE label=?)', Date.now(), actor, 'node.created', label, label),
    statement(env, 'INSERT INTO nodes (id,label,inbound,transport,flow,onexray,happ,key_hash) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(label) DO NOTHING',
      id, label, inbound, input.transport, flow, one, happ, keyHash),
  ]);
  if (!result[1].meta.changes) throw new HttpError(409, 'node_exists');
  return { id, key };
}

export async function renameNode(env: Env, actor: string, id: string, input: Record<string, unknown>) {
  const label = stringField(input.label, 1, 60);
  const condition = 'id=? AND label<>? AND NOT EXISTS (SELECT 1 FROM nodes WHERE label=?)';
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

interface NodeConfigRow {
  id: string;
  label: string;
  inbound: string;
  transport: 'reality' | 'xhttp';
  flow: string;
  onexray: string;
  happ: string;
}

async function nodeConfigRow(env: Env, id: string) {
  const row = await statement(env, 'SELECT id,label,inbound,transport,flow,onexray,happ FROM nodes WHERE id=?', id)
    .first<NodeConfigRow>();
  if (!row) throw new HttpError(404, 'node_missing');
  return row;
}

function nodeRevision(row: NodeConfigRow) {
  return hash(JSON.stringify([row.id, row.label, row.inbound, row.transport, row.flow, row.onexray, row.happ]));
}

export async function getNodeConfig(env: Env, id: string) {
  const row = await nodeConfigRow(env, id);
  return { ...row, onexray: JSON.parse(row.onexray), happ: JSON.parse(row.happ), revision: await nodeRevision(row) };
}

export async function updateNodeConfig(env: Env, actor: string, id: string, input: Record<string, unknown>) {
  const current = await nodeConfigRow(env, id);
  if (typeof input.revision !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(input.revision)) {
    throw new HttpError(400, 'invalid_input');
  }
  if (input.revision !== await nodeRevision(current)) throw new HttpError(409, 'stale_version');
  const label = stringField(input.label, 1, 60);
  const inbound = stringField(input.inbound, 1, 100);
  if (input.transport !== 'reality' && input.transport !== 'xhttp') throw new HttpError(400, 'invalid_transport');
  const { one, happ, flow } = templates(input.onexray, input.happ, input.transport);
  // The installed agent checks its configured inbound and rejects flow changes against its saved state.
  if (inbound !== current.inbound || flow !== current.flow) throw new HttpError(409, 'node_agent_config_locked');
  const next: NodeConfigRow = { id, label, inbound, transport: input.transport, flow, onexray: one, happ };
  const revision = await nodeRevision(next);
  if (revision === input.revision) return { id, label, revision };

  // Compare only editable configuration, not last_seen or the agent key: polling and key rotation
  // must not invalidate an edit or change assignments. Audit and write share one atomic D1 batch.
  const incompatible = !canRoute(one) || !canRoute(happ);
  const routeGuard = 'NOT EXISTS (SELECT 1 FROM assignments a JOIN users u ON u.id=a.user_id '
    + 'WHERE a.node_id=nodes.id AND a.selected=1 AND u.route_set_id IS NOT NULL)';
  const condition = 'id=? AND label=? AND inbound=? AND transport=? AND flow=? AND onexray=? AND happ=? '
    + 'AND NOT EXISTS (SELECT 1 FROM nodes other WHERE other.label=? AND other.id<>?)'
    + (incompatible ? ' AND ' + routeGuard : '');
  const params = [id, current.label, current.inbound, current.transport, current.flow, current.onexray, current.happ, label, id];
  const [, , result] = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,? FROM nodes WHERE ' + condition,
      Date.now(), actor, 'node.config_updated', label, ...params),
    statement(env,'UPDATE node_health SET client_checked_at=NULL WHERE node_id=? AND ?=1 AND EXISTS(SELECT 1 FROM nodes WHERE '+condition+')',id,one!==current.onexray||happ!==current.happ?1:0,...params),
    statement(env, 'UPDATE nodes SET label=?,transport=?,onexray=?,happ=? WHERE ' + condition,
      label, input.transport, one, happ, ...params),
  ]);
  if (!result.meta.changes) {
    if (await nodeRevision(await nodeConfigRow(env, id)) !== input.revision) throw new HttpError(409, 'stale_version');
    if (await statement(env, 'SELECT id FROM nodes WHERE label=? AND id<>?', label, id).first()) {
      throw new HttpError(409, 'node_exists');
    }
    if (incompatible) throw new HttpError(409, 'routing_conflict');
    throw new HttpError(409, 'stale_version');
  }
  return { id, label, revision };
}

export async function rotateNodeKey(env: Env, actor: string, id: string) {
  const key = secret();
  const result = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,label FROM nodes WHERE id=?', Date.now(), actor, 'node.key_rotated', id),
    statement(env, 'UPDATE nodes SET key_hash=?,last_seen=NULL WHERE id=?', await hash(key), id),
  ]);
  if (!result[1].meta.changes) throw new HttpError(404, 'node_missing');
  return { id, key };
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
  const nodes = await statement(env, 'SELECT onexray,happ FROM nodes WHERE id IN (SELECT value FROM json_each(?))', selected)
    .all<{ onexray: string; happ: string }>();
  if (nodes.results.length !== ids.length) throw new HttpError(400, 'invalid_nodes');
  if (routeSetId !== null) {
    if (!await statement(env, 'SELECT 1 FROM route_sets WHERE id=?', routeSetId).first()) {
      throw new HttpError(404, 'route_set_missing');
    }
    if (nodes.results.some(node => !canRoute(node.onexray) || !canRoute(node.happ))) {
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
  const { name, expires, enabled, ids, routeSetId } = await userInput(env, input);
  const id = crypto.randomUUID();
  const token = secret();
  const [tokenHash, tokenCipher, credentials] = await Promise.all([
    hash(token), seal(env, 'token:' + id, token),
    Promise.all(ids.map(node => seal(env, 'credential:' + id + ':' + node, crypto.randomUUID()))),
  ]);
  await writeUser(env, routeSetId, [
    statement(env, 'INSERT INTO users (id,name,enabled,expires_at,token_hash,token_cipher,route_set_id) VALUES (?,?,?,?,?,?,?)',
      id, name, enabled, expires, tokenHash, tokenCipher, routeSetId),
    ...ids.map((node, i) => statement(env,
      'INSERT INTO assignments (user_id,node_id,selected,credential,desired_version) VALUES (?,?,1,?,1)',
      id, node, credentials[i])),
    env.DB.prepare('UPDATE sync_state SET generation=generation+1 WHERE id=1'),
    event(env, actor, 'user.created', id),
  ]);
  return { id, token };
}

async function getUser(env: Env, id: string) {
  const user = await statement(env, 'SELECT id,name,enabled,expires_at,version,route_set_id FROM users WHERE id=?', id).first<User>();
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
  const guard = 'EXISTS (SELECT 1 FROM users WHERE id=? AND version=?)';
  const statements = [
    statement(env, 'UPDATE assignments SET selected=(node_id IN (SELECT value FROM json_each(?))), desired_version=? '
      + 'WHERE user_id=? AND (selected != (node_id IN (SELECT value FROM json_each(?))) OR (selected=1 AND ?=1)) AND ' + guard,
      selected, next, id, selected, entitlementChanged, id, user.version),
    ...ids.map((node, i) => statement(env,
      'INSERT INTO assignments (user_id,node_id,selected,credential,desired_version) '
      + 'SELECT ?,?,1,?,? WHERE ' + guard + ' ON CONFLICT(user_id,node_id) DO NOTHING',
      id, node, credentials[i], next, id, user.version)),
    statement(env, 'UPDATE sync_state SET generation=generation+1 WHERE id=1 AND ' + guard
      + ' AND (?=1 OR EXISTS (SELECT 1 FROM assignments WHERE user_id=? AND desired_version=?))',
    id, user.version, entitlementChanged, id, next),
    event(env, actor, enabled === user.enabled ? 'user.updated' : enabled ? 'user.enabled' : 'user.disabled', id, user),
    statement(env, 'UPDATE users SET name=?,enabled=?,expires_at=?,version=?,route_set_id=? WHERE id=? AND version=?',
      name, enabled, expires, next, routeSetId, id, user.version),
  ];
  const result = await writeUser(env, routeSetId, statements);
  if (!result[result.length - 1].meta.changes) throw new HttpError(409, 'stale_version');
  return { id, version: next };
}

export async function subscriptionToken(env: Env, actor: string, id: string, rotate: boolean) {
  if (!rotate) {
    const row = await statement(env, 'SELECT token_cipher FROM users WHERE id=?', id).first<{ token_cipher: string }>();
    if (!row) throw new HttpError(404, 'user_missing');
    return { token: await unseal(env, 'token:' + id, row.token_cipher) };
  }
  const token = secret();
  const result = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,id FROM users WHERE id=?', Date.now(), actor, 'user.link_rotated', id),
    statement(env, 'UPDATE users SET token_hash=?,token_cipher=? WHERE id=?',
      await hash(token), await seal(env, 'token:' + id, token), id),
  ]);
  if (!result[1].meta.changes) throw new HttpError(404, 'user_missing');
  return { token };
}

async function profileRows(env: Env, user: { token: string } | { id: string }, format: string, now: number) {
  const column = format === 'happ' ? 'n.happ' : 'n.onexray';
  const byToken = 'token' in user;
  const identity = byToken ? await hash(user.token) : user.id;
  // A single statement reads authorization and the profiles from the same database snapshot.
  const result = await statement(env,
    'SELECT u.id AS user_id,u.expires_at,n.id AS node_id,n.label,' + column + ' AS config,a.credential,r.rules AS route_rules FROM users u '
    + 'LEFT JOIN route_sets r ON r.id=u.route_set_id '
    + 'LEFT JOIN (assignments a JOIN nodes n ON n.id=a.node_id) ON a.user_id=u.id '
    + "AND a.selected=1 AND a.reported_version=a.desired_version AND a.reported='ready' "
    + `WHERE ${byToken ? 'u.token_hash' : 'u.id'}=? AND u.enabled=1 AND (u.expires_at IS NULL OR u.expires_at>?) ORDER BY n.label`,
    identity, now).all<{ user_id: string; node_id: string | null; label: string; config: string;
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
  const node = await statement(env, 'SELECT id,inbound,flow FROM nodes WHERE key_hash=?', keyHash)
    .first<{ id: string; inbound: string; flow: string }>();
  if (!node) throw new HttpError(401, 'agent_unauthorized');
  return { ...node, keyHash };
}

export async function snapshot(env: Env, node: Awaited<ReturnType<typeof nodeIdentity>>) {
  const [state, { results }] = await env.DB.batch<{ generation: number } & Assignment & {
    enabled: number; expires_at: number | null; credential: string;
  }>([
    statement(env, 'SELECT generation FROM sync_state WHERE id=1 AND EXISTS (SELECT 1 FROM nodes WHERE id=? AND key_hash=?)', node.id, node.keyHash),
    statement(env, 'SELECT a.*,u.enabled,u.expires_at FROM assignments a JOIN users u ON a.user_id=u.id '
      + 'JOIN nodes n ON a.node_id=n.id WHERE a.node_id=? AND n.key_hash=? ORDER BY a.user_id', node.id, node.keyHash),
  ]);
  if (!state.results[0]) throw new HttpError(401, 'agent_unauthorized');
  return {
    node_id: node.id, inbound: node.inbound, flow: node.flow, generation: state.results[0].generation,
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
  const health=input.health===undefined?null:checkHealth(input.health,node.inbound);
  const statements = input.entries.map(value => {
    if (!value || typeof value !== 'object' || !uuidPattern.test(String(value.user_id))
      || !Number.isSafeInteger(value.version) || value.version < 1
      || !['ready', 'removed', 'error'].includes(value.status)) throw new HttpError(400, 'invalid_report');
    return statement(env, 'UPDATE assignments AS a SET reported_version=desired_version,reported=? '
      + 'WHERE node_id=? AND user_id=? AND desired_version=? '
      + 'AND EXISTS (SELECT 1 FROM nodes WHERE id=? AND key_hash=?) '
      + "AND (?='error' OR (?='ready')=(a.selected=1 AND EXISTS "
      + '(SELECT 1 FROM users u WHERE u.id=a.user_id AND enabled=1 AND (expires_at IS NULL OR expires_at>?))))',
      value.status, node.id, value.user_id, value.version, node.id, node.keyHash, value.status, value.status, now);
  });
  const result = await env.DB.batch([
    statement(env, 'UPDATE nodes SET last_seen=? WHERE id=? AND key_hash=?', now, node.id, node.keyHash),
    ...statements,
    statement(env,"UPDATE node_enrollments SET status='connected',connected_at=?,revision=revision+1 WHERE node_id=? AND status='approved' AND EXISTS(SELECT 1 FROM nodes WHERE id=? AND key_hash=?)",now,node.id,node.id,node.keyHash),
    ...(health?[statement(env,"INSERT INTO node_health(node_id,api_ok,checked_at,issue,agent_version,xray_version) SELECT id,?,?,?,?,? FROM nodes WHERE id=? AND key_hash=? ON CONFLICT(node_id) DO UPDATE SET api_ok=excluded.api_ok,checked_at=excluded.checked_at,issue=excluded.issue,agent_version=excluded.agent_version,xray_version=excluded.xray_version",health.api_ok?1:0,now,health.issue,health.agent_version,health.xray_version,node.id,node.keyHash)]:[]),
  ]);
  if (!result[0].meta.changes) throw new HttpError(401, 'agent_unauthorized');
  return { applied: result.slice(1,1+statements.length).map(row => Boolean(row.meta.changes)) };
}
