import { templates, uuidPattern } from './config';
import { type Env, HttpError, hash, seal, secret, unseal } from './security';

export interface User {
  id: string;
  name: string;
  enabled: number;
  expires_at: number | null;
  version: number;
}

export interface Assignment {
  user_id: string;
  node_id: string;
  selected: number;
  desired_version: number;
  reported_version: number | null;
  reported: 'ready' | 'removed' | 'error' | null;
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
  const [nodes, users, assignments, audit] = await env.DB.batch([
    env.DB.prepare('SELECT id,label,inbound,transport,last_seen FROM nodes ORDER BY label'),
    env.DB.prepare('SELECT id,name,enabled,expires_at,version FROM users ORDER BY name,id'),
    env.DB.prepare('SELECT user_id,node_id,selected,desired_version,reported_version,reported FROM assignments'),
    env.DB.prepare('SELECT at,actor,action,target FROM audit ORDER BY id DESC LIMIT 50'),
  ]);
  return { nodes: nodes.results, users: users.results, assignments: assignments.results, audit: audit.results };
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

export async function rotateNodeKey(env: Env, actor: string, id: string) {
  const key = secret();
  const result = await env.DB.batch([
    statement(env, 'INSERT INTO audit (at,actor,action,target) SELECT ?,?,?,label FROM nodes WHERE id=?', Date.now(), actor, 'node.key_rotated', id),
    statement(env, 'UPDATE nodes SET key_hash=?,last_seen=NULL WHERE id=?', await hash(key), id),
  ]);
  if (!result[1].meta.changes) throw new HttpError(404, 'node_missing');
  return { id, key };
}

async function userInput(env: Env, input: Record<string, unknown>) {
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
  const result = await statement(env, 'SELECT count(*) AS total FROM nodes WHERE id IN (SELECT value FROM json_each(?))', selected)
    .first<{ total: number }>();
  if (result?.total !== ids.length) throw new HttpError(400, 'invalid_nodes');
  return { name, expires: expires as number | null, enabled: Number(input.enabled), ids, selected };
}

export async function addUser(env: Env, actor: string, input: Record<string, unknown>) {
  const { name, expires, enabled, ids } = await userInput(env, input);
  const id = crypto.randomUUID();
  const token = secret();
  const [tokenHash, tokenCipher, credentials] = await Promise.all([
    hash(token), seal(env, 'token:' + id, token),
    Promise.all(ids.map(node => seal(env, 'credential:' + id + ':' + node, crypto.randomUUID()))),
  ]);
  await env.DB.batch([
    statement(env, 'INSERT INTO users (id,name,enabled,expires_at,token_hash,token_cipher) VALUES (?,?,?,?,?,?)',
      id, name, enabled, expires, tokenHash, tokenCipher),
    ...ids.map((node, i) => statement(env,
      'INSERT INTO assignments (user_id,node_id,selected,credential,desired_version) VALUES (?,?,1,?,1)',
      id, node, credentials[i])),
    env.DB.prepare('UPDATE sync_state SET generation=generation+1 WHERE id=1'),
    event(env, actor, 'user.created', id),
  ]);
  return { id, token };
}

async function getUser(env: Env, id: string) {
  const user = await statement(env, 'SELECT id,name,enabled,expires_at,version FROM users WHERE id=?', id).first<User>();
  if (!user) throw new HttpError(404, 'user_missing');
  return user;
}

export async function updateUser(env: Env, actor: string, id: string, input: Record<string, unknown>) {
  const user = await getUser(env, id);
  if (user.version !== input.version) throw new HttpError(409, 'stale_version');
  const { name, expires, enabled, ids, selected } = await userInput(env, input);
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
    statement(env, 'UPDATE sync_state SET generation=generation+1 WHERE id=1 AND ' + guard, id, user.version),
    event(env, actor, enabled === user.enabled ? 'user.updated' : enabled ? 'user.enabled' : 'user.disabled', id, user),
    statement(env, 'UPDATE users SET name=?,enabled=?,expires_at=?,version=? WHERE id=? AND version=?',
      name, enabled, expires, next, id, user.version),
  ];
  const result = await env.DB.batch(statements);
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

export async function subscriptionRows(env: Env, token: string, format: string, now: number) {
  const column = format === 'happ' ? 'n.happ' : 'n.onexray';
  // A single statement reads authorization and the profiles from the same database snapshot.
  const result = await statement(env,
    'SELECT u.id AS user_id,n.id AS node_id,n.label,' + column + ' AS config,a.credential FROM users u '
    + 'LEFT JOIN (assignments a JOIN nodes n ON n.id=a.node_id) ON a.user_id=u.id '
    + "AND a.selected=1 AND a.reported_version=a.desired_version AND a.reported='ready' "
    + 'WHERE u.token_hash=? AND u.enabled=1 AND (u.expires_at IS NULL OR u.expires_at>?) ORDER BY n.label',
    await hash(token), now).all<{ user_id: string; node_id: string | null; label: string; config: string; credential: string }>();
  if (!result.results.length) throw new HttpError(404, 'subscription_missing');
  return result.results.filter(row => row.node_id !== null);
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
  ]);
  if (!result[0].meta.changes) throw new HttpError(401, 'agent_unauthorized');
  return { applied: result.slice(1).map(row => Boolean(row.meta.changes)) };
}
