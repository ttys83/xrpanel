import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as createTLSServer } from 'node:https';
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
const geoAssets = process.env.XRPANEL_TEST_GEODATA;
const routeInput = {
  name: 'Домашние маршруты', domains: ['Example.COM.', 'example.com', 'пример.рф'],
  ips: ['127.0.0.2/32', '2001:0db8::/32'], geosite: ['private'], geoip: ['PRIVATE'],
};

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
      HAPP_PROFILE_TITLE: 'Панель xrpanel', HAPP_ANNOUNCE: 'Профиль обновлён',
      HAPP_SUPPORT_URL: 'https://support.example/help', HAPP_PROFILE_WEB_PAGE_URL: 'https://panel.example/',
    },
  }));
  db = await mf.getD1Database('DB');
  const schema = await readFile('migrations/0001_init.sql', 'utf8');
  await db.batch(schema.split(';').map(part => part.trim()).filter(Boolean).map(part => db.prepare(part)));
  await db.prepare('INSERT INTO users (id,name,enabled,token_hash,token_cipher) VALUES (?,?,0,?,?)')
    .bind(manualId, 'Пользователь до миграции', 'fixture-hash', 'fixture-cipher').run();
  const routingMigration = await readFile('migrations/0002_route_sets.sql', 'utf8');
  await db.batch(routingMigration.split(';').map(part => part.trim()).filter(Boolean).map(part => db.prepare(part)));
  const onboarding=await readFile('migrations/0003_onboarding.sql','utf8');
  await db.batch(onboarding.split(';').map(s=>s.trim()).filter(Boolean).map(s=>db.prepare(s)));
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
  const isJson = response.headers.get('Content-Type')?.startsWith('application/json');
  return { status: response.status, headers: response.headers, data: await (isJson ? response.json() : response.text()) };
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
  const nodePath = 'nodes/' + a.id;
  assert.equal((await admin(nodePath, 'PATCH', { label: 'other' }, 'https://other.example')).status, 403);
  assert.equal((await admin(nodePath, 'PATCH', { label: ' ' })).status, 400);
  assert.equal((await admin('nodes/' + crypto.randomUUID(), 'PATCH', { label: 'missing' })).status, 404);
  assert.equal((await admin(nodePath, 'PATCH', { label: 'test-xhttp' })).data.error, 'node_exists');
  const beforeRename = (await state(a)).data;
  const rename = await admin(nodePath, 'PATCH', { label: '  Test renamed  ' });
  assert.equal(rename.status, 200);
  assert.deepEqual(rename.data, { id: a.id, label: 'Test renamed' });
  assert.equal((await admin(nodePath, 'PATCH', { label: 'Test renamed' })).status, 200);
  const afterRename = (await state(a)).data;
  assert.equal(afterRename.generation, beforeRename.generation);
  assert.deepEqual(afterRename.entries, beforeRename.entries);
  const renamed = await sub(first.token);
  assert.equal(renamed.status, 200);
  assert.equal(renamed.data[0].remarks, 'xrpanel | Test renamed');
  assert.deepEqual(renamed.data[0].outbounds, one.data[0].outbounds);
  const renameState = (await admin('state')).data;
  assert.equal(renameState.nodes.find(node => node.id === a.id).label, 'Test renamed');
  assert.deepEqual(renameState.audit.filter(event => event.action === 'node.renamed').map(event => event.target),
    ['Test renamed']);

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

test('admin can copy a VLESS URI for each ready server assigned to the user', async () => {
  const reality = structuredClone(profile);
  const realityOutbound = reality.outbounds[0];
  realityOutbound.settings = {
    address: '2001:db8::1', port: 8443, id: '{{UUID}}', encryption: 'none', flow: 'xtls-rprx-vision',
  };
  realityOutbound.streamSettings.network = 'raw';
  realityOutbound.streamSettings.realitySettings = {
    serverName: 'reality.example', password: 'reality-public-key',
    fingerprint: 'chrome', shortId: '0123abcd', spiderX: '/a b?c=d',
  };
  const http = structuredClone(xhttp);
  Object.assign(http.outbounds[0].streamSettings.tlsSettings, { fingerprint: 'firefox', alpn: ['h2', 'http/1.1'] });
  http.outbounds[0].streamSettings.xhttpSettings = {
    host: 'http.example', path: '/encoded path?x=y', mode: 'stream-up', extra: { noGRPCHeader: true },
  };
  const makeNode = async (label, transport, template) => {
    const response = await admin('nodes', 'POST', { label, inbound: 'vless', transport, onexray: template, happ: template });
    assert.equal(response.status, 201);
    return response.data;
  };
  const a = await makeNode('A · REALITY', 'reality', reality);
  const b = await makeNode('B · XHTTP', 'xhttp', http);
  const user = await enroll('Прямые ссылки', [a.id, b.id]);
  const path = 'users/' + user.id + '/link';
  assert.equal((await req(root + path)).status, 401);
  assert.deepEqual((await admin(path)).data, { token: user.token, vless: [] });

  const aUuid = (await state(a)).data.entries.find(entry => entry.user_id === user.id).uuid;
  const bUuid = (await state(b)).data.entries.find(entry => entry.user_id === user.id).uuid;
  await report(a, user.id, 1, 'ready');
  assert.deepEqual((await admin(path)).data.vless.map(link => link.label), ['A · REALITY']);
  await report(b, user.id, 1, 'ready');

  const { vless } = (await admin(path)).data;
  assert.deepEqual(vless.map(link => link.label), ['A · REALITY', 'B · XHTTP']);
  const [aUrl, bUrl] = vless.map(link => new URL(link.url));
  assert.equal(aUrl.protocol, 'vless:');
  assert.equal(aUrl.username, aUuid);
  assert.equal(aUrl.host, '[2001:db8::1]:8443');
  assert.equal(decodeURIComponent(aUrl.hash.slice(1)), 'xrpanel | A · REALITY');
  assert.deepEqual(Object.fromEntries(aUrl.searchParams), {
    encryption: 'none', flow: 'xtls-rprx-vision', type: 'tcp', security: 'reality', sni: 'reality.example',
    pbk: 'reality-public-key', fp: 'chrome', sid: '0123abcd', spx: '/a b?c=d',
  });
  assert.equal(bUrl.protocol, 'vless:');
  assert.equal(bUrl.username, bUuid);
  assert.equal(bUrl.host, 'vpn.example:443');
  assert.deepEqual(Object.fromEntries(bUrl.searchParams), {
    encryption: 'none', type: 'xhttp', security: 'tls', sni: 'vpn.example', fp: 'firefox', alpn: 'h2,http/1.1',
    host: 'http.example', path: '/encoded path?x=y', mode: 'stream-up', extra: '{"noGRPCHeader":true}',
  });

  const invalid = structuredClone(reality);
  invalid.outbounds[0].settings.address = 'invalid\\host';
  const invalidNode = await makeNode('C · Некорректный адрес', 'reality', invalid);
  const legacyUser = await enroll('Старый шаблон', [invalidNode.id]);
  await report(invalidNode, legacyUser.id, 1, 'ready');
  assert.deepEqual((await admin('users/' + legacyUser.id + '/link')).data, { token: legacyUser.token, vless: [] });

  const disabled = await admin('users/' + user.id, 'PATCH', { ...user.body, enabled: false, version: 1 });
  assert.equal(disabled.status, 200);
  assert.deepEqual((await admin(path)).data.vless, []);
});

test('named route sets: migration, preview, same links, pinned geo assets and conflict checks', async () => {
  assert.equal((await admin('state')).data.users.find(user => user.id === manualId).route_set_id, null);
  assert.equal((await req(root + 'routes/catalog')).status, 401);
  assert.equal((await admin('routes', 'POST', { ...routeInput, geosite: ['missing-category'] })).data.error, 'unknown_geodata_category');
  assert.equal((await admin('routes', 'POST', { ...routeInput, domains: ['http://example.com'] })).data.error, 'invalid_route_domain');
  assert.equal((await admin('routes', 'POST', { ...routeInput, ips: ['1.2.3.4/33'] })).data.error, 'invalid_route_ip');
  assert.equal((await admin('routes', 'POST', { ...routeInput, ips: ['::g'] })).data.error, 'invalid_route_ip');
  const creation = await admin('routes', 'POST', routeInput);
  assert.equal(creation.status, 201);
  const firstSet = creation.data.id;
  assert.equal((await admin('routes', 'POST', routeInput)).data.error, 'route_set_name_exists');
  const secondSet = (await admin('routes', 'POST', {
    name: 'Другой набор', domains: ['lan.example'], ips: [], geosite: [], geoip: [],
  })).data.id;
  assert.match(secondSet, uuid);

  const firstNode = await register('route-reality');
  const secondNode = await register('route-xhttp', 'xhttp');
  const u = await enroll('Проверка маршрутов', [firstNode.id, secondNode.id]);
  await report(firstNode, u.id, 1, 'ready');
  await report(secondNode, u.id, 1, 'ready');
  const original = (await sub(u.token)).data;
  const before = (await state(firstNode)).data.generation;
  const preview = await admin('routes/preview', 'POST', { ...routeInput, node_id: firstNode.id, format: 'onexray' });
  assert.equal(preview.status, 200);
  assert.equal(preview.data.default_outbound, 'proxy');
  assert.deepEqual(preview.data.inbounds, [{
    tag: 'tunIn', protocol: 'tun',
    sniffing: { enabled: true, routeOnly: true, destOverride: ['http', 'tls', 'quic', 'fakedns'] },
  }]);
  assert.match(preview.data.geodata_version, /^\d{12}$/);
  assert.doesNotMatch(JSON.stringify(preview.data), /UUID|credential|vless|vpn\.example/);
  assert.deepEqual(preview.data.routing.rules.map(rule => rule.domain ?? rule.ip), [
    ['domain:example.com', 'domain:xn--e1afmkfd.xn--p1ai', 'geosite:private'],
    ['127.0.0.2/32', '2001:db8::/32', 'geoip:private'],
  ]);
  assert.equal((await admin('users/' + u.id, 'PATCH', {
    ...u.body, version: 1, route_set_id: firstSet,
  })).status, 200);
  assert.equal((await state(firstNode)).data.generation, before);
  for (const format of ['onexray', 'happ']) {
    const subscription = await sub(u.token, format);
    assert.equal(subscription.status, 200);
    const metadata = JSON.parse(Buffer.from(subscription.headers.get('routing').split('/').pop(), 'base64'));
    assert.match(metadata.Geoipurl, new RegExp('/' + preview.data.geodata_version + '/geoip.dat$'));
    assert.match(metadata.Geositeurl, new RegExp('/' + preview.data.geodata_version + '/geosite.dat$'));
    for (const [i, client] of subscription.data.entries()) {
      assert.deepEqual(client.outbounds[0], original[i].outbounds[0]);
      assert.equal(client.outbounds[1].protocol, 'freedom');
      assert.deepEqual(client.routing, preview.data.routing);
    }
    if (format === 'happ') {
      assert.equal(subscription.headers.get('sniffing-enable'), '1');
      assert.deepEqual(subscription.data[0].inbounds[0], {
        tag: 'socks', listen: '127.0.0.1', port: 10808, protocol: 'socks',
        sniffing: { enabled: true, metadataOnly: false, routeOnly: true, destOverride: ['http', 'tls', 'quic'] },
      });
    } else {
      assert.deepEqual(subscription.data[0].inbounds[0].sniffing, preview.data.inbounds[0].sniffing);
    }
  }
  assert.equal((await admin('routes/' + firstSet, 'DELETE', { version: 1 })).data.error, 'route_set_in_use');
  assert.equal((await admin('routes/' + firstSet, 'PATCH', { ...routeInput, name: 'Другой набор', version: 1 })).data.error,
    'route_set_name_exists');
  assert.equal((await admin('routes/' + firstSet, 'PATCH', { ...routeInput, domains: ['changed.example'], version: 1 })).status, 200);
  assert.equal((await admin('routes/' + firstSet, 'PATCH', { ...routeInput, version: 1 })).data.error, 'stale_version');
  assert.equal((await sub(u.token)).data[0].routing.rules[0].domain[0], 'domain:changed.example');
  assert.equal((await admin('users/' + u.id, 'PATCH', {
    ...u.body, version: 2, route_set_id: secondSet,
  })).status, 200);
  const manual = await sub(u.token, 'happ');
  assert.equal(manual.headers.get('routing'), null);
  assert.deepEqual(manual.data[0].routing.rules[0].domain, ['domain:lan.example']);
  assert.equal((await admin('users/' + u.id, 'PATCH', { ...u.body, version: 3, route_set_id: null })).status, 200);
  const unchanged = await sub(u.token);
  assert.equal(unchanged.headers.get('routing'), null);
  assert.deepEqual(unchanged.data, original);
  assert.equal((await admin('routes/' + firstSet, 'DELETE', { version: 2 })).status, 200);

  const appManaged = (await admin('nodes', 'POST', {
    label: 'route-app-managed', inbound: 'vless', transport: 'reality', onexray: profile,
    happ: { ...profile, inbounds: [] },
  })).data;
  const appManagedUser = (await admin('users', 'POST', {
    ...u.body, nodes: [appManaged.id], route_set_id: secondSet,
  })).data;
  await report(appManaged, appManagedUser.id, 1, 'ready');
  const appManagedHapp = await sub(appManagedUser.token, 'happ');
  assert.equal(appManagedHapp.headers.get('sniffing-enable'), '1');
  assert.equal(appManagedHapp.headers.get('tun-type'), null);
  assert.deepEqual(appManagedHapp.data[0].inbounds, []);
  const rolledBack = await sub(appManagedUser.token, 'happ&happ_tun=xray');
  assert.equal(rolledBack.status, 200);
  assert.deepEqual(rolledBack.data, appManagedHapp.data);
  const withSocks = await sub(appManagedUser.token, 'happ&happ_inbound=socks');
  assert.equal(withSocks.status, 200);
  assert.equal(withSocks.headers.get('tun-type'), 'xray');
  assert.deepEqual(withSocks.data[0], {
    ...appManagedHapp.data[0],
    inbounds: [{
      tag: 'mixed', protocol: 'socks', listen: '127.0.0.1', port: 10808, settings: { udp: true },
      sniffing: preview.data.inbounds[0].sniffing,
    }],
  });
  assert.equal((await sub(appManagedUser.token, 'onexray&happ_inbound=socks')).data.error, 'invalid_happ_inbound');
  assert.equal((await sub(appManagedUser.token, 'happ&happ_inbound=other')).data.error, 'invalid_happ_inbound');

  const happ = { ...profile, routing: { rules: [{ type: 'field', domain: ['domain:old.example'], outboundTag: 'proxy' }] } };
  const conflict = (await admin('nodes', 'POST', {
    label: 'route-conflict', inbound: 'vless', transport: 'reality', onexray: profile, happ,
  })).data;
  assert.equal((await admin('routes/preview', 'POST', { ...routeInput, node_id: conflict.id, format: 'happ' })).data.error, 'routing_conflict');
  assert.equal((await admin('users/' + u.id, 'PATCH', {
    ...u.body, nodes: [conflict.id], version: 4, route_set_id: secondSet,
  })).data.error, 'routing_conflict');
  const legacy = await enroll('Свои правила', [conflict.id]);
  await report(conflict, legacy.id, 1, 'ready');
  assert.deepEqual((await sub(legacy.token, 'happ')).data[0].routing, happ.routing);
});

test('native Happ: VLESS links, standard metadata and managed routing', async () => {
  const routeSet = (await admin('routes', 'POST', { ...routeInput, name: 'Профиль Happ' })).data;
  const reality = structuredClone(profile);
  reality.outbounds[0].settings.vnext[0].users[0].flow = 'xtls-rprx-vision';
  Object.assign(reality.outbounds[0].streamSettings.realitySettings, { shortId: 'aa', spiderX: '/info' });
  const tls = structuredClone(xhttp);
  tls.outbounds[0].settings = { address: '2001:db8::1', port: 443, id: '{{UUID}}', encryption: 'none' };
  Object.assign(tls.outbounds[0].streamSettings.tlsSettings, { alpn: ['h2', 'http/1.1'] });
  Object.assign(tls.outbounds[0].streamSettings.xhttpSettings, {
    host: 'vpn.example', path: '/test path', mode: 'packet-up', extra: { scMaxEachPostBytes: 1200000 },
  });
  const [a, b] = await Promise.all([
    admin('nodes', 'POST', { label: 'А Happ REALITY', inbound: 'vless', transport: 'reality', onexray: reality, happ: reality }),
    admin('nodes', 'POST', { label: 'Б Happ XHTTP', inbound: 'vless', transport: 'xhttp', onexray: tls, happ: tls }),
  ]);
  assert.equal(a.status, 201);
  assert.equal(b.status, 201);
  const expiresAt = Date.now() + 1800000;
  const body = { name: 'Native Happ', enabled: true, expires_at: expiresAt, nodes: [a.data.id, b.data.id] };
  const entry = await admin('users', 'POST', { ...body, route_set_id: routeSet.id });
  assert.equal(entry.status, 201);
  const { id, token } = entry.data;
  await report(a.data, id, 1, 'ready');
  await report(b.data, id, 1, 'ready');
  const native = await sub(token, 'happ-native');
  assert.equal(native.status, 200);
  assert.match(native.headers.get('content-type'), /^text\/plain/);
  assert.equal(native.headers.get('tun-type'), 'xray');
  assert.equal(native.headers.get('routing-enable'), 'true');
  assert.equal(native.headers.get('profile-update-interval'), '1');
  const unicodeHeader = name => Buffer.from(native.headers.get(name).slice('base64:'.length), 'base64').toString();
  assert.equal(unicodeHeader('profile-title'), 'Панель xrpanel');
  assert.equal(unicodeHeader('announce'), 'Профиль обновлён');
  assert.equal(native.headers.get('support-url'), 'https://support.example/help');
  assert.equal(native.headers.get('profile-web-page-url'), 'https://panel.example/');
  assert.equal(native.headers.get('subscription-userinfo'), 'expire=' + Math.floor(expiresAt / 1000));

  const routing = link => JSON.parse(Buffer.from(link.slice('happ://routing/onadd/'.length), 'base64'));
  const metadata = routing(native.headers.get('routing'));
  const preview = await admin('routes/preview', 'POST', { ...routeInput, node_id: a.data.id, format: 'happ-native' });
  assert.equal(preview.status, 200);
  assert.deepEqual(preview.data.routing_profile, metadata);
  assert.doesNotMatch(JSON.stringify(preview.data), /\{\{UUID\}\}|vless:\/\//);
  assert.equal(metadata.Name, 'xrpanel');
  assert.equal(metadata.GlobalProxy, 'true');
  assert.equal(metadata.DomainStrategy, 'IPIfNonMatch');
  assert.deepEqual(metadata.DirectSites, ['domain:example.com', 'domain:xn--e1afmkfd.xn--p1ai', 'geosite:private']);
  assert.deepEqual(metadata.DirectIp, ['127.0.0.2/32', '2001:db8::/32', 'geoip:private']);
  assert.match(metadata.Geoipurl, /\/\d{12}\/geoip\.dat$/);
  const [rawLink, xhttpLink] = native.data.trim().split('\n').map(line => new URL(line));
  assert.match(rawLink.username, uuid);
  assert.match(xhttpLink.username, uuid);
  assert.notEqual(rawLink.username, xhttpLink.username);
  assert.equal(decodeURIComponent(rawLink.hash.slice(1)), 'xrpanel | А Happ REALITY');
  assert.equal(rawLink.searchParams.get('type'), 'tcp');
  assert.equal(rawLink.searchParams.get('security'), 'reality');
  assert.equal(rawLink.searchParams.get('pbk'), profile.outbounds[0].streamSettings.realitySettings.publicKey);
  assert.equal(rawLink.searchParams.get('sid'), 'aa');
  assert.equal(rawLink.searchParams.get('spx'), '/info');
  assert.equal(rawLink.searchParams.get('flow'), 'xtls-rprx-vision');
  assert.equal(xhttpLink.hostname, '[2001:db8::1]');
  assert.equal(xhttpLink.searchParams.get('type'), 'xhttp');
  assert.equal(xhttpLink.searchParams.get('security'), 'tls');
  assert.equal(xhttpLink.searchParams.get('mode'), 'packet-up');
  assert.equal(xhttpLink.searchParams.get('sni'), 'vpn.example');
  assert.equal(xhttpLink.searchParams.get('alpn'), 'h2,http/1.1');
  assert.equal(xhttpLink.searchParams.get('host'), 'vpn.example');
  assert.equal(xhttpLink.searchParams.get('path'), '/test path');
  assert.match(xhttpLink.href, /path=%2Ftest%20path/);
  assert.deepEqual(JSON.parse(xhttpLink.searchParams.get('extra')), { scMaxEachPostBytes: 1200000 });

  const domains = Array.from({ length: 420 }, (_, i) => 'route-' + i + '.example.com');
  assert.equal((await admin('routes/' + routeSet.id, 'PATCH', {
    ...routeInput, name: 'Профиль Happ', version: 1, domains,
  })).status, 200);
  const large = await sub(token, 'happ-native');
  assert.equal(large.headers.get('routing'), null);
  const [profileLine, ...links] = large.data.trim().split('\n');
  assert.equal(routing(profileLine).Name, metadata.Name);
  assert.equal(routing(profileLine).DirectSites.length, domains.length + 1);
  assert.equal(links.join('\n'), native.data.trim());

  assert.equal((await admin('users/' + id, 'PATCH', { ...body, version: 1, route_set_id: null })).status, 200);
  const disabled = await sub(token, 'happ-native');
  assert.equal(disabled.headers.get('routing'), 'happ://routing/off');
  assert.equal(disabled.headers.get('routing-enable'), '0');
  assert.equal(disabled.data, native.data);
  assert.equal((await sub(token, 'happ-native&happ_inbound=socks')).status, 400);
  assert.equal((await sub('A'.repeat(43), 'happ-native')).status, 404);

  const custom = (await admin('nodes', 'POST', {
    label: 'Custom DNS', inbound: 'vless', transport: 'reality',
    onexray: reality, happ: { ...reality, dns: { servers: ['localhost'] } },
  })).data;
  const customUser = await enroll('Happ JSON fallback', [a.data.id, custom.id]);
  await report(a.data, customUser.id, 1, 'ready');
  await report(custom, customUser.id, 1, 'ready');
  assert.equal((await sub(customUser.token, 'happ-native')).data.error, 'happ_native_use_json');
  const compatible = await sub(customUser.token, 'happ&happ_inbound=socks');
  assert.equal(compatible.status, 200);
  assert.deepEqual(compatible.data.find(profile => profile.remarks.endsWith('Custom DNS')).dns, { servers: ['localhost'] });
});

function listen(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => resolve(server.address().port));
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

test('real Xray: GeoData loads and explicit routes use the expected exit',
  { skip: !binaryPaths[0] || !geoAssets, timeout: 35000 }, async () => {
    const [xray] = binaryPaths;
    await mkdir(path.join(cwd, '.wrangler'), { recursive: true });
    const directory = await mkdtemp(path.join(cwd, '.wrangler', 'routing-integration-'));
    const env = { ...process.env, XRAY_LOCATION_ASSET: path.resolve(geoAssets) };
    const echoSource = (request, response) => response.end(request.socket.remoteAddress);
    const target = () => createServer(echoSource);
    const targets = [target(), target(), target()];
    let client;
    const logs = [];
    function startCore(file) {
      const core = spawn(xray, ['run', '-c', file], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      for (const stream of [core.stdout, core.stderr]) stream.on('data', data => logs.push(data.toString()));
      return core;
    }
    async function configuration(name, config) {
      const file = path.join(directory, name + '.json');
      await writeFile(file, JSON.stringify(config));
      await execute(xray, ['run', '-test', '-c', file], { env });
      return file;
    }
    try {
      const routeSet = (await admin('routes', 'POST', {
        name: 'Проверка ядра', domains: ['direct.test', 'sniff-only.test'], ips: ['127.0.0.2/32', '::1/128'],
        geosite: ['private'], geoip: ['ca'],
      })).data;
      const { data: node } = await admin('nodes', 'POST', {
        label: 'routing-core', inbound: 'vless', transport: 'reality', onexray: profile,
        happ: { ...profile, inbounds: [] },
      });
      const user = (await admin('users', 'POST', {
        name: 'Проверка ядра', nodes: [node.id], enabled: true, expires_at: null, route_set_id: routeSet.id,
      })).data;
      await report(node, user.id, 1, 'ready');
      await configuration('onexray', (await sub(user.token)).data[0]);
      await configuration('happ', (await sub(user.token, 'happ')).data[0]);
      const one = (await sub(user.token, 'happ&happ_inbound=socks')).data[0];
      await configuration('happ-socks', one);

      const [targetPort, rangePort, ipv6Port, socksPort] = [
        await listen(targets[0]), await listen(targets[1], '127.0.0.2'), await listen(targets[2], '::1'),
        await freePort(),
      ];
      // Give the default outbound a separate loopback source address to observe the route chosen by Xray.
      one.outbounds[0] = { tag: one.outbounds[0].tag, protocol: 'freedom', sendThrough: '127.0.0.2' };
      one.outbounds[1].streamSettings = { sockopt: { domainStrategy: 'UseIP' } };
      one.inbounds[0].port = socksPort;
      one.dns = { hosts: { 'direct.test': '127.0.0.1', 'sniff-only.test': '127.0.0.2',
        'resolved.test': '127.0.0.2', localhost: '127.0.0.1' },
        servers: ['localhost'] };
      const clientFile = await configuration('client', one);
      client = startCore(clientFile);
      async function exit(host, port, httpHost) {
        const { stdout } = await execute('curl', [
          '--fail', '--silent', '--show-error', '--max-time', '2', '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:' + socksPort,
          ...(httpHost ? ['--header', 'Host: ' + httpHost] : []),
          'http://' + host + ':' + port,
        ]);
        return stdout;
      }
      await eventually(async () => await exit('127.0.0.1', targetPort) === '127.0.0.2');
      assert.equal(await exit('127.0.0.1', targetPort, 'sniff-only.test'), '127.0.0.1');
      const keyFile = path.join(directory, 'tls-key.pem');
      const certFile = path.join(directory, 'tls-cert.pem');
      await execute('openssl', ['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-noenc', '-days', '1', '-subj', '/CN=sniff-only.test', '-addext', 'subjectAltName=DNS:sniff-only.test',
        '-keyout', keyFile, '-out', certFile]);
      const tlsTarget = createTLSServer({ key: await readFile(keyFile), cert: await readFile(certFile) }, echoSource);
      targets.push(tlsTarget);
      const tlsPort = await listen(tlsTarget);
      const { stdout } = await execute('curl', [
        '--fail', '--silent', '--show-error', '--max-time', '2', '--noproxy', '', '--proxy', 'socks5://127.0.0.1:' + socksPort,
        '--resolve', 'sniff-only.test:' + tlsPort + ':127.0.0.1', '--cacert', certFile, 'https://sniff-only.test:' + tlsPort,
      ]);
      assert.equal(stdout, '127.0.0.1');
      assert.equal(await exit('direct.test', targetPort), '127.0.0.1');
      assert.equal(await exit('127.0.0.2', rangePort), '127.0.0.1');
      assert.equal(await exit('[::1]', ipv6Port), '::1');
      assert.equal(await exit('resolved.test', rangePort), '127.0.0.1');
      assert.equal(await exit('localhost', targetPort), '127.0.0.1');
      await stop(client);
      one.routing.rules[1].ip = ['geoip:private'];
      const geoipFile = await configuration('client-geoip', one);
      client = startCore(geoipFile);
      await eventually(async () => await exit('127.0.0.1', targetPort) === '127.0.0.1');
    } catch (error) {
      throw new Error(logs.join('').slice(-6000), { cause: error });
    } finally {
      await stop(client);
      await Promise.all(targets.map(server => new Promise(resolve => server.close(resolve))));
      await rm(directory, { recursive: true, force: true });
    }
  });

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

test('edit saved server configuration without changing agent credentials or user assignments', async () => {
  const n = await register('editable-node');
  const user = await enroll('Editable node user', [n.id]);
  const initial = (await state(n)).data;
  assert.deepEqual((await report(n, user.id, 1, 'ready')).data.applied, [true]);
  const readyBefore = (await state(n)).data;
  const path = 'nodes/' + n.id + '/config';
  assert.equal((await req(root + path)).status, 401);
  assert.equal((await req(root + path, { authorization: adminHeader, host: 'https://sub.example' })).status, 404);
  const loaded = await admin(path);
  assert.equal(loaded.status, 200);
  const saved = loaded.data;
  assert.equal(saved.id, n.id);
  assert.equal(saved.inbound, 'vless');
  assert.equal(saved.transport, 'reality');
  assert.deepEqual(saved.onexray, profile);
  assert.equal(saved.happ.inbounds[0].protocol, 'socks');
  assert.match(saved.revision, /^[A-Za-z0-9_-]{43}$/);
  assert.equal('key' in saved || 'key_hash' in saved, false);
  assert.equal('onexray' in (await admin('state')).data.nodes.find(v => v.id === n.id), false);
  const edited = structuredClone(saved);
  edited.label = 'Edited node';
  for (const p of [edited.onexray, edited.happ]) {
    p.outbounds[0].settings.vnext[0].address = 'new.example';
    p.outbounds[0].settings.vnext[0].port = 8443;
  }
  assert.equal((await admin(path, 'PATCH', edited, 'https://other.example')).status, 403);
  const changed = await admin(path, 'PATCH', edited);
  assert.equal(changed.status, 200);
  assert.notEqual(changed.data.revision, saved.revision);
  assert.deepEqual((await admin(path)).data.onexray, edited.onexray);
  assert.equal((await admin(path, 'PATCH', edited)).data.error, 'stale_version');
  const agentAfter = (await state(n)).data;
  assert.deepEqual(agentAfter, readyBefore);
  assert.equal(agentAfter.entries[0].uuid, initial.entries[0].uuid);
  for (const format of ['onexray', 'happ']) {
    const result = await sub(user.token, format);
    assert.equal(result.status, 200);
    assert.equal(result.data[0].outbounds[0].settings.vnext[0].address, 'new.example');
    assert.equal(result.data[0].outbounds[0].settings.vnext[0].users[0].id, initial.entries[0].uuid);
  }
  const direct = (await admin('users/' + user.id + '/link')).data;
  assert.equal(direct.token, user.token);
  assert.equal(new URL(direct.vless[0].url).hostname, 'new.example');
  assert.equal((await admin('state')).data.audit.filter(e => e.action === 'node.config_updated' && e.target === edited.label).length, 1);
  const current = (await admin(path)).data;
  assert.equal((await admin(path, 'PATCH', { ...current, inbound: 'other' })).data.error, 'node_agent_config_locked');
  const flow = structuredClone(current);
  for (const p of [flow.onexray, flow.happ]) p.outbounds[0].settings.vnext[0].users[0].flow = 'xtls-rprx-vision';
  assert.equal((await admin(path, 'PATCH', flow)).data.error, 'node_agent_config_locked');
  assert.equal((await admin(path, 'PATCH', { ...current, onexray: { ...profile, privateKey: 'fixture' } })).status, 400);
  const other = await register('already-existing-node');
  assert.equal((await admin(path, 'PATCH', { ...current, label: 'already-existing-node' })).data.error, 'node_exists');
  assert.equal((await admin('nodes/' + crypto.randomUUID() + '/config')).status, 404);
  assert.equal((await admin(path, 'PATCH', current)).status, 200);
  assert.deepEqual((await admin(path)).data, current);
  assert.equal((await admin('state')).data.audit.filter(e => e.action === 'node.config_updated' && e.target === edited.label).length, 1);
  assert.equal((await state(other)).status, 200);
});

test('editing a server rejects stale and route-conflicting configurations', async () => {
  const n = await register('routed editable node');
  const route = await admin('routes', 'POST', { ...routeInput, name: 'Edit node routing test' });
  assert.equal(route.status, 201);
  const u = await enroll('Edit routed user', [n.id]);
  assert.equal((await admin('users/' + u.id, 'PATCH', { ...u.body, version: 1, route_set_id: route.data.id })).status, 200);
  const path = 'nodes/' + n.id + '/config';
  const original = (await admin(path)).data;
  const conflict = structuredClone(original);
  conflict.onexray.routing = { rules: [{ type: 'field', domain: ['example.com'], outboundTag: 'proxy' }] };
  assert.equal((await admin(path, 'PATCH', conflict)).data.error, 'routing_conflict');
  assert.deepEqual((await admin(path)).data, original);
  await admin('nodes/' + n.id, 'PATCH', { label: 'routed node renamed' });
  assert.equal((await admin(path, 'PATCH', original)).data.error, 'stale_version');
});

test('parallel server configuration edits preserve the winning revision and support a matching transport', async () => {
  const n = await register('parallel edit node');
  const path = 'nodes/' + n.id + '/config';
  const original = (await admin(path)).data;
  const first = { ...original, label: 'parallel edit first' };
  const second = { ...original, label: 'parallel edit second' };
  const attempts = await Promise.all([admin(path, 'PATCH', first), admin(path, 'PATCH', second)]);
  assert.deepEqual(attempts.map(result => result.status).sort(), [200, 409]);
  const winner = attempts.find(result => result.status === 200).data;
  assert.equal(attempts.find(result => result.status === 409).data.error, 'stale_version');
  const current = (await admin(path)).data;
  assert.equal(current.label, winner.label);
  assert.equal(current.revision, winner.revision);
  assert.equal((await admin('state')).data.audit.filter(event => event.action === 'node.config_updated'
    && [first.label, second.label].includes(event.target)).length, 1);
  assert.equal((await admin(path, 'PATCH', { ...current, transport: 'xhttp' })).data.error, 'invalid_transport');
  assert.equal((await admin(path, 'PATCH', { ...current, transport: 'xhttp', onexray: xhttp, happ: xhttp })).status, 200);
  assert.equal((await admin(path)).data.transport, 'xhttp');
  assert.equal((await state(n)).status, 200);
});
