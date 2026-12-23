import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { promisify } from 'node:util';
import { build } from 'esbuild';
import { convertV4MiniflareOptions, Miniflare } from 'miniflare';

const execute = promisify(execFile);
const cwd = process.cwd();
const origin = 'http://127.0.0.1';
const adminHeader = 'Basic ' + Buffer.from('admin:local-test').toString('base64');
const root = '/api/v1/admin/';
const uuid = /^[a-f0-9-]{36}$/;
const binaryPaths = [process.env.XRPANEL_TEST_XRAY, process.env.XRPANEL_TEST_AGENT];
let mf, db;

const profile = {
  outbounds: [{
    protocol: 'vless', tag: 'proxy',
    settings: { vnext: [{ address: 'vpn.example', port: 443, users: [{ id: '{{UUID}}', encryption: 'none' }] }] },
    streamSettings: { network: 'tcp', security: 'reality',
      realitySettings: { serverName: 'vpn.example', publicKey: Buffer.alloc(32, 13).toString('base64url'), fingerprint: 'chrome' } },
  }],
};
const xhttp = structuredClone(profile);
xhttp.outbounds[0].streamSettings = { network: 'xhttp', security: 'tls', tlsSettings: { serverName: 'vpn.example' },
  xhttpSettings: { path: '/xrpanel-test' } };
const manualId = '00000000-0000-4000-8000-000000000001';

before(async () => {
  const bundle = await build({ entryPoints: ['src/index.ts'], bundle: true, write: false, format: 'esm', target: 'es2022' });
  const index = await readFile('public/index.html', 'utf8');
  mf = new Miniflare(convertV4MiniflareOptions({
    modules: [{ type: 'ESModule', path: path.join(cwd, 'entry.js'), contents: bundle.outputFiles[0].text }],
    compatibilityDate: '2026-12-01',
    d1Databases: { DB: 'xrpanel-tests' },
    serviceBindings: { ASSETS: () => new Response(index, { headers: { 'Content-Type': 'text/html' } }) },
    bindings: {
      DATA_KEY_V1: Buffer.alloc(32, 11).toString('base64'), LOCAL_ADMIN_PASSWORD: 'local-test',
      ADMIN_HOST: 'admin.example', PUBLIC_HOST: 'sub.example', ACCESS_ISSUER: '', ACCESS_AUDIENCE: '', ADMIN_EMAILS: '',
    },
  }));
  db = await mf.getD1Database('DB');
  const schema = await readFile('migrations/0001_init.sql', 'utf8');
  await db.batch(schema.split(';').map(part => part.trim()).filter(Boolean).map(part => db.prepare(part)));
});
after(async () => mf?.dispose());

test('admin page displays the package version under the logo', async () => {
  const { version } = JSON.parse(await readFile('package.json', 'utf8'));
  const response = await mf.dispatchFetch(origin + '/', { headers: { Authorization: adminHeader } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Cache-Control'), 'private, no-store');
  assert.ok((await response.text()).includes('<span class="brand-version">v.' + version + '</span>'));
});

async function req(route, { method = 'GET', authorization, body, host = origin, originHeader } = {}) {
  const headers = {};
  if (authorization) headers.Authorization = authorization;
  if (originHeader) headers.Origin = originHeader;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await mf.dispatchFetch(host + route, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  assert.equal(response.headers.get('Cache-Control'), 'private, no-store');
  return { status: response.status, headers: response.headers, data: await response.json() };
}

function admin(route, method = 'GET', body, originHeader = origin) {
  return req(root + route, { method, body, authorization: adminHeader, originHeader });
}
const key = node => 'Bearer ' + node.key;
const state = node => req('/api/v1/agent/state', { authorization: key(node) });
const report = (node, id, version, status) => req('/api/v1/agent/report', {
  method: 'POST', authorization: key(node), body: { entries: [{ user_id: id, version, status }] },
});
const sub = (token, format = 'onexray') => req('/sub/' + token + '?format=' + format);
async function register(label, transport = 'reality', inbound = 'vless') {
  const onexray = transport === 'reality' ? profile : xhttp;
  const happ = { ...onexray, inbounds: [{ tag: 'socks', listen: '127.0.0.1', port: 10808, protocol: 'socks' }] };
  const creation = await admin('nodes', 'POST', { label, inbound, transport, onexray, happ });
  assert.equal(creation.status, 201);
  return creation.data;
}
async function enroll(name, nodes, expires = null) {
  const body = { name, enabled: true, expires_at: expires, nodes };
  const provision = await admin('users', 'POST', body);
  assert.equal(provision.status, 201);
  return { ...provision.data, body };
}

test('D1 lifecycle, access isolation, partial subscription, expiry and hostile input', async () => {
  assert.equal((await req(root + 'state')).status, 401);
  assert.equal((await req(root + 'state', { host: 'https://sub.example', authorization: adminHeader })).status, 404);
  assert.equal((await req(root + 'state', { host: 'https://admin.example', authorization: adminHeader })).status, 401);
  assert.equal((await admin('nodes', 'POST', {}, 'https://other.example')).status, 403);
  const a = await register('test-reality');
  const b = await register('test-xhttp', 'xhttp');
  const rejected = await admin('nodes', 'POST', {
    label: 'unexpected', inbound: 'vless', transport: 'reality', onexray: { ...profile, privateKey: 'fixture' }, happ: profile,
  });
  assert.equal(rejected.status, 400);

  const first = await enroll('Первый', [a.id, b.id]);
  const second = await enroll('Второй', [b.id]);
  const aState = (await state(a)).data;
  const bState = (await state(b)).data;
  assert.deepEqual(aState.entries.map(entry => entry.user_id), [first.id]);
  const bFirst = bState.entries.find(entry => entry.user_id === first.id);
  const bSecond = bState.entries.find(entry => entry.user_id === second.id);
  assert.match(aState.entries[0].uuid, uuid);
  assert.notEqual(aState.entries[0].uuid, bFirst.uuid);
  assert.notEqual(bFirst.uuid, bSecond.uuid);
  assert.deepEqual((await report(a, second.id, 1, 'ready')).data.applied, [false]);
  assert.equal((await sub(first.token)).status, 503);
  assert.equal((await sub(first.token, 'unknown')).status, 400);
  assert.equal((await sub('A'.repeat(43))).status, 404);

  assert.deepEqual((await report(a, first.id, 1, 'ready')).data.applied, [true]);
  const one = await sub(first.token);
  assert.equal(one.status, 200);
  assert.equal(one.headers.get('profile-title'), 'xrpanel');
  assert.equal(one.data.length, 1);
  assert.equal(one.data[0].remarks, 'xrpanel | test-reality');
  assert.equal(one.data[0].outbounds[0].settings.vnext[0].users[0].id, aState.entries[0].uuid);
  assert.equal(one.data[0].inbounds, undefined);
  const happ = await sub(first.token, 'happ');
  assert.equal(happ.headers.get('profile-update-interval'), '1');
  assert.equal(happ.data[0].inbounds[0].protocol, 'socks');
  await report(b, first.id, 1, 'ready');
  await report(b, second.id, 1, 'ready');
  assert.equal((await sub(first.token)).data.length, 2);
  assert.equal((await sub(second.token)).data.length, 1);

  const update = await admin('users/' + first.id, 'PATCH', { ...first.body, version: 1, nodes: [b.id] });
  assert.equal(update.status, 200);
  assert.equal((await admin('users/' + first.id, 'PATCH', { ...first.body, version: 1 })).status, 409);
  assert.equal((await sub(first.token)).data.length, 1);
  assert.deepEqual((await report(a, first.id, 1, 'ready')).data.applied, [false]);
  assert.deepEqual((await report(a, first.id, 2, 'removed')).data.applied, [true]);

  const rotate = (await admin('users/' + first.id + '/link', 'POST')).data;
  assert.equal((await sub(first.token)).status, 404);
  assert.equal((await sub(rotate.token)).status, 200);
  assert.equal((await admin('users/' + first.id + '/link')).data.token, rotate.token);
  assert.equal((await admin('users/' + first.id, 'PATCH', { ...first.body, version: 2, nodes: [b.id], enabled: false })).status, 200);
  assert.equal((await sub(rotate.token)).status, 404);
  assert.deepEqual((await report(b, first.id, 1, 'ready')).data.applied, [false]);
  assert.deepEqual((await report(b, first.id, 3, 'removed')).data.applied, [true]);

  const expired = await enroll('Истёк', [a.id], Date.now() - 5000);
  assert.equal((await sub(expired.token)).status, 404);
  assert.deepEqual((await report(a, expired.id, 1, 'ready')).data.applied, [false]);
  assert.deepEqual((await report(a, expired.id, 1, 'removed')).data.applied, [true]);
  const changedKey = (await admin('nodes/' + a.id + '/key', 'POST')).data;
  assert.equal((await state(a)).status, 401);
  assert.equal((await state(changedKey)).status, 200);
  const audit = (await admin('state')).data;
  assert.ok(audit.audit.some(event => event.action === 'user.disabled'));
  assert.doesNotMatch(JSON.stringify(audit), new RegExp(first.token + '|' + aState.entries[0].uuid));
});

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function stop(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise(resolve => {
    child.once('exit', resolve);
    child.kill('SIGTERM');
  });
}

async function freePort() {
  const server = createServer();
  const port = await listen(server);
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function eventually(fn, timeout = 12000) {
  const end = Date.now() + timeout;
  let error;
  while (Date.now() < end) {
    try { if (await fn()) return; } catch (issue) { error = issue; }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  throw error ?? new Error('Timed out waiting for expected state');
}

test('real Xray and agent: add, block, preserve manual user, restart and expire while offline',
  { skip: !binaryPaths.every(Boolean), timeout: 95000 }, async () => {
    const [xray, agent] = binaryPaths;
    await mkdir(path.join(cwd, '.wrangler'), { recursive: true });
    const directory = await mkdtemp(path.join(cwd, '.wrangler', 'agent-integration-'));
    const apiPort = await freePort();
    const port = await freePort();
    const apiAddress = '127.0.0.1:' + apiPort;
    const configPath = path.join(directory, 'xray.json');
    let core, daemon, online = true;
    const proxy = createServer(async (request, response) => {
      if (!online) {
        response.writeHead(503).end();
        return;
      }
      try {
        const parts = [];
        for await (const part of request) parts.push(part);
        const headers = { Authorization: request.headers.authorization };
        if (request.headers['content-type']) headers['Content-Type'] = request.headers['content-type'];
        const result = await mf.dispatchFetch(origin + request.url, {
          method: request.method, headers, body: parts.length ? Buffer.concat(parts) : undefined,
        });
        response.writeHead(result.status, { 'Content-Type': 'application/json' }).end(await result.text());
      } catch {
        response.writeHead(502).end();
      }
    });
    try {
      const proxyPort = await listen(proxy);
      const n = await register('integration-reality');
      const u = await enroll('Временный', [n.id], Date.now() + 20000);
      const blocked = await enroll('Отключаемый', [n.id]);
      const initial = (await state(n)).data.entries;
      const item = initial.find(entry => entry.user_id === u.id);
      const blockedAccount = initial.find(entry => entry.user_id === blocked.id);
      await writeFile(configPath, JSON.stringify({
        log: { loglevel: 'none' }, api: { tag: 'api', listen: apiAddress, services: ['HandlerService'] },
        inbounds: [{ tag: 'vless', listen: '127.0.0.1', port, protocol: 'vless',
          settings: { decryption: 'none', clients: [{ id: manualId, email: 'manual@example.test' }] } }],
        outbounds: [{ protocol: 'freedom' }],
      }));
      for (const format of [profile, xhttp]) {
        const rendered = JSON.stringify(format).replace('{{UUID}}', item.uuid);
        const testConfig = path.join(directory, 'client.json');
        await writeFile(testConfig, rendered);
        await execute(xray, ['run', '-test', '-c', testConfig]);
      }
      function startCore() { return spawn(xray, ['run', '-c', configPath], { stdio: 'ignore' }); }
      function startDaemon(prefix = 'XRPANEL') {
        return spawn(agent, [], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env,
          [prefix + '_PANEL']: 'http://127.0.0.1:' + proxyPort, [prefix + '_AGENT_KEY']: n.key,
          [prefix + '_NODE_ID']: n.id, [prefix + '_STATE_DIR']: directory,
          XRAY_BIN: xray, XRAY_API: apiAddress, XRAY_INBOUND: 'vless',
        } });
      }
      async function users() {
        const response = await execute(xray, ['api', 'inbounduser', '-s=' + apiAddress, '-tag=vless']);
        return JSON.parse(response.stdout).users ?? [];
      }
      const present = entries => entries.some(user => user.account?.id === item.uuid);
      core = startCore();
      await eventually(async () => (await users()).some(user => user.account?.id === manualId));
      daemon = startDaemon('AIRONET');
      await eventually(async () => (await sub(u.token)).status === 200);
      assert.equal((await sub(blocked.token)).status, 200);
      assert.equal((await users()).find(user => user.account?.id === item.uuid)?.email,
        'aironet.' + u.id + '@managed.invalid');
      assert.equal((await admin('users/' + blocked.id, 'PATCH', {
        ...blocked.body, enabled: false, version: 1,
      })).status, 200);
      assert.equal((await sub(blocked.token)).status, 404);
      await stop(daemon);
      daemon = startDaemon();
      await eventually(async () => {
        const reported = (await state(n)).data.entries.find(entry => entry.user_id === blocked.id);
        return reported.reported === 'removed';
      });
      assert.ok(!(await users()).some(user => user.account?.id === blockedAccount.uuid));
      await stop(daemon);
      await stop(core);
      online = false;
      core = startCore();
      await eventually(async () => (await users()).length === 1);
      daemon = startDaemon();
      await eventually(async () => present(await users()));
      await eventually(async () => !present(await users()), 24000);
      assert.ok((await users()).some(user => user.account?.id === manualId));
      assert.equal((await sub(u.token)).status, 404);
    } finally {
      await stop(daemon);
      await stop(core);
      await new Promise(resolve => proxy.close(resolve));
      await rm(directory, { force: true, recursive: true });
    }
  });
