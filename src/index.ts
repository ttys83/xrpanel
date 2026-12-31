import {archive,deactivateOrDelete,reconnectNode,retireNode,confirmRetire} from './lifecycle';
import {ingestTraffic,registerDrain,userTraffic,cleanupTraffic} from './traffic';
import { listEnrollments, releaseInfo, createEnrollment, adminEnrollment, patchEnrollment, approveEnrollment, cancelEnrollment, enrollPublic, throttle, cleanup, checkClient } from './enrollment';
import { version } from '../package.json';
import {generateNodeLink,generateNodeProfile} from './node-model';
import {checkXrayRelease,xrayRelease} from './release-check';
import {bundledGeoCatalog,validateGeoCatalog} from './geodata';
import {activeGeo,geoState,checkGeo,activateGeo} from './geodata-store';
import {applyModels,modelPreflight} from './model-migration';
import { happHeaders, happNativeRouting, happVlessLink } from './happ';
import { canRoute, catalog, compileRouting, geoHeader, happJsonRoutingHeader, type RoutingRules } from './routing';
import { administrator, type Env, HttpError, localMode, readObject, unseal } from './security';
import { addNode, addUser, deleteRouteSet, getNodeConfig, nodeIdentity, overview, previewRouteSet, renameNode, report, rotateNodeKey, saveRouteSet, snapshot, subscriptionRows, subscriptionToken, updateNodeConfig, updateUser, userLinkRows } from './store';

const securityHeaders = {
  'Cache-Control': 'private, no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
};

function reply(payload: unknown, status = 200, headers?: Record<string, string>) {
  return Response.json(payload, { status, headers: { ...securityHeaders, ...headers } });
}

async function publicRoutes(request: Request, url: URL, env: Env) {
  const en = /^\/api\/v1\/enroll\/(claim|status)$/.exec(url.pathname);
  if(en && request.method==='POST') {
    if(url.search) throw new HttpError(400,'invalid_enrollment');
    await throttle(env,request,en[1]);
    return reply(await enrollPublic(env,en[1],request,await readObject(request)));
  }
  const match = /^\/sub\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
  if (request.method === 'GET' && match) {
    const formats = url.searchParams.getAll('format');
    const format = formats[0];
    if (formats.length !== 1 || !['onexray', 'happ', 'happ-native'].includes(format)) {
      throw new HttpError(400, 'invalid_format');
    }
    const happInbound = url.searchParams.getAll('happ_inbound');
    if (happInbound.length && (happInbound.length !== 1 || happInbound[0] !== 'socks' || format !== 'happ')) {
      throw new HttpError(400, 'invalid_happ_inbound');
    }
    const useHappSocks = happInbound.length === 1;
    const fallbackInbound = format === 'onexray' ? 'tun' : useHappSocks ? 'socks' : undefined;
    const rows = await subscriptionRows(env, match[1], format === 'onexray' ? 'onexray' : 'happ', Date.now());
    if (!rows.length) throw new HttpError(503, 'no_ready_profiles');
    const rules = rows[0].route_rules === null ? null : JSON.parse(rows[0].route_rules) as RoutingRules;
    if(rows[0].geo_active_version&&!rows[0].geo_manifest)throw new HttpError(503,'geodata_registry_missing');
    const mode=rows[0].route_mode??'exclude',geo={...(rows[0].geo_manifest?validateGeoCatalog(JSON.parse(rows[0].geo_manifest)):bundledGeoCatalog),...(rows[0].geo_activated_at?{activated_at:rows[0].geo_activated_at}:{})};
    const ready=await Promise.all(rows.map(async row=>{
      if(!row.model)throw new HttpError(503,'node_model_missing');
      const model=JSON.parse(row.model),credential=await unseal(env,'credential:'+row.user_id+':'+row.node_id,row.credential);
      const profile=generateNodeProfile(model,format==='onexray'?'onexray':'happ',credential,row.label);
      if(rules&&!canRoute(JSON.stringify(profile)))throw new HttpError(503,'routing_conflict');
      return {model,credential,profile,label:row.label};
    }));
    const headers: Record<string, string> = format === 'onexray'
      ? { 'profile-title': 'xrpanel' }
      : happHeaders(env, rows[0].expires_at, useHappSocks || format === 'happ-native');
    if (format === 'happ-native') {
      if (ready.some(x=>!happVlessLink(x.profile))) throw new HttpError(422, 'happ_native_use_json');
      const links=ready.map(x=>generateNodeLink(x.model,x.credential,x.label));
      const routingLine = happNativeRouting(rules, headers,mode,geo);
      return new Response(routingLine + links.join('\n') + '\n', {
        headers: { ...securityHeaders, ...headers, 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }

    const profiles = ready.map(({profile}) => {
      if (!rules) return profile;
      const { routing, outbounds, inbounds } = compileRouting(profile, rules, fallbackInbound,mode);
      return { ...profile, routing, outbounds, inbounds };
    });
    const routingHeader = rules && geoHeader(rules,mode,geo);
    if(routingHeader)headers.routing=routingHeader;
    if(format==='happ'&&rules){
      headers['routing-enable']='true';
      headers.routing=happJsonRoutingHeader(rules,mode,geo);
    }
    if(format==='happ'&&!rules){headers.routing='happ://routing/off';headers['routing-enable']='0';}
    if (format === 'happ' && rules && (rules.domains.length || rules.geosite.length)) headers['sniffing-enable'] = '1';
    return reply(profiles, 200, headers);
  }
  if (url.pathname === '/api/v1/agent/state' && request.method === 'GET') {
    return reply(await snapshot(env, await nodeIdentity(env, request.headers.get('Authorization'))));
  }
  if (url.pathname === '/api/v1/agent/report' && request.method === 'POST') {
    const node = await nodeIdentity(env, request.headers.get('Authorization'));
    return reply(await report(env, node, await readObject(request)));
  }
  if(url.pathname==='/api/v1/agent/traffic'&&request.method==='POST')return reply(await ingestTraffic(env,request.headers.get('Authorization'),await readObject(request)));
  if(url.pathname==='/api/v1/agent/traffic/drain'&&request.method==='POST')return reply(await registerDrain(env,request.headers.get('Authorization'),await readObject(request)));
  throw new HttpError(404, 'not_found');
}

async function adminRoutes(request: Request, url: URL, env: Env) {
  const actor = await administrator(request, url, env);
  if (request.method !== 'GET' && request.headers.get('Origin') !== url.origin) {
    throw new HttpError(403, 'invalid_origin');
  }
  const path = url.pathname;
  if(path==='/api/v1/admin/models/preflight'&&request.method==='GET')return reply(await modelPreflight(env));
  if(path==='/api/v1/admin/models/apply'&&request.method==='POST')return reply(await applyModels(env,actor,await readObject(request)));
  if(path==='/api/v1/admin/geodata'&&request.method==='GET')return reply(await geoState(env));
  if(path==='/api/v1/admin/geodata/check'&&request.method==='POST')return reply(await checkGeo(env));
  if(path==='/api/v1/admin/geodata/activate'&&request.method==='POST')return reply(await activateGeo(env,actor,await readObject(request)));
  if(path==='/api/v1/admin/geodata/rollback'&&request.method==='POST')return reply(await activateGeo(env,actor,await readObject(request),true));
  if(path==='/api/v1/admin/archive'&&request.method==='GET')return reply(await archive(env));
  const ud=/^\/api\/v1\/admin\/users\/([a-f0-9-]{36})(?:\/(deactivate|traffic))?$/.exec(path);
  if(ud){
    if(ud[2]==='traffic'&&request.method==='GET')return reply(await userTraffic(env,ud[1],url));
    if(ud[2]==='deactivate'&&request.method==='POST')return reply(await deactivateOrDelete(env,actor,ud[1],await readObject(request),false));
    if(!ud[2]&&request.method==='DELETE')return reply(await deactivateOrDelete(env,actor,ud[1],await readObject(request),true));
  }
  const nd=/^\/api\/v1\/admin\/nodes\/([a-f0-9-]{36})\/(reconnect|retire|retire\/confirm)$/.exec(path);
  if(nd&&request.method==='POST')return reply(await(nd[2]==='reconnect'?reconnectNode:nd[2]==='retire/confirm'?confirmRetire:retireNode)(env,actor,nd[1],await readObject(request)));

  if (path === '/api/v1/admin/state' && request.method === 'GET') {
    const publicOrigin = localMode(url, env) ? url.origin : 'https://' + env.PUBLIC_HOST;
    return reply({ ...await overview(env), publicOrigin, enrollments:await listEnrollments(env), agentRelease:releaseInfo(env,url),geodata:await geoState(env),xrayRelease:await xrayRelease(env) });
  }
  if(path==='/api/v1/admin/enrollments' && request.method==='POST') return reply(await createEnrollment(env,actor,await readObject(request)),201);
  if(path==='/api/v1/admin/enrollments' && request.method==='GET') return reply({enrollments:await listEnrollments(env)});
  const enroll=/^\/api\/v1\/admin\/enrollments\/([a-f0-9-]{36})(?:\/(approve|cancel))?$/.exec(path);
  if(enroll){
    if(!enroll[2] && request.method==='GET')return reply(await adminEnrollment(env,enroll[1]));
    if(!enroll[2] && request.method==='PATCH')return reply(await patchEnrollment(env,enroll[1],await readObject(request)));
    if(enroll[2]==='approve' && request.method==='POST')return reply(await approveEnrollment(env,actor,enroll[1],await readObject(request)));
    if(enroll[2]==='cancel' && request.method==='POST'){
      if(Object.keys(await readObject(request)).length)throw new HttpError(400,'invalid_enrollment');
      return reply(await cancelEnrollment(env,actor,enroll[1]));
    }
  }
  const test=/^\/api\/v1\/admin\/nodes\/([a-f0-9-]{36})\/client-check$/.exec(path);
  if(test && request.method==='POST')return reply(await checkClient(env,test[1],actor,await readObject(request)));
  if (path === '/api/v1/admin/nodes' && request.method === 'POST') {
    return reply(await addNode(env, actor, await readObject(request)), 201);
  }
  if (path === '/api/v1/admin/users' && request.method === 'POST') {
    return reply(await addUser(env, actor, await readObject(request)), 201);
  }
  if (path === '/api/v1/admin/routes/catalog' && request.method === 'GET') return reply(catalog(await activeGeo(env)));
  if (path === '/api/v1/admin/routes/preview' && request.method === 'POST') {
    return reply(await previewRouteSet(env, await readObject(request)));
  }
  if (path === '/api/v1/admin/routes' && request.method === 'POST') {
    return reply(await saveRouteSet(env, actor, await readObject(request)), 201);
  }
  const routeSet = /^\/api\/v1\/admin\/routes\/([a-f0-9-]{36})$/.exec(path);
  if (routeSet && request.method === 'PATCH') {
    return reply(await saveRouteSet(env, actor, await readObject(request), routeSet[1]));
  }
  if (routeSet && request.method === 'DELETE') {
    return reply(await deleteRouteSet(env, actor, routeSet[1], (await readObject(request)).version));
  }
  const user = /^\/api\/v1\/admin\/users\/([a-f0-9-]{36})(\/link)?$/.exec(path);
  if (user) {
    if (user[2] && request.method === 'GET') {
      const { token } = await subscriptionToken(env, actor, user[1], false);
      const rows = await userLinkRows(env, user[1], Date.now());
      const links = await Promise.all(rows.map(async row => {
        const credential = await unseal(env, 'credential:' + row.user_id + ':' + row.node_id, row.credential);
        if(!row.model)throw new HttpError(503,'node_model_missing');
        const url=generateNodeLink(JSON.parse(row.model),credential,row.label);
        return url === null ? null : { label: row.label, url };
      }));
      return reply({ token, vless: links.filter(link => link !== null) });
    }
    if (user[2] && request.method === 'POST') return reply(await subscriptionToken(env, actor, user[1], true));
    if (!user[2] && request.method === 'PATCH') return reply(await updateUser(env, actor, user[1], await readObject(request)));
  }
  const nodeConfig = /^\/api\/v1\/admin\/nodes\/([a-f0-9-]{36})\/config$/.exec(path);
  if (nodeConfig && request.method === 'GET') return reply(await getNodeConfig(env, nodeConfig[1]));
  if (nodeConfig && request.method === 'PATCH') {
    return reply(await updateNodeConfig(env, actor, nodeConfig[1], await readObject(request)));
  }
  const node = /^\/api\/v1\/admin\/nodes\/([a-f0-9-]{36})(\/key)?$/.exec(path);
  if (node) {
    if (node[2] && request.method === 'POST') return reply(await rotateNodeKey(env, actor, node[1]));
    if (!node[2] && request.method === 'PATCH') {
      return reply(await renameNode(env, actor, node[1], await readObject(request)));
    }
  }
  if (request.method === 'GET' && ['/', '/app.js', '/style.css','/wizard.js','/client-model.js','/vless-import.js','/traffic-view.js','/ui-format.js'].includes(path)) {
    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    for (const [name, value] of Object.entries(securityHeaders)) headers.set(name, value);
    if (path === '/' && response.ok) {
      headers.delete('ETag');
      headers.delete('Last-Modified');
      headers.delete('Content-Length');
      return new HTMLRewriter()
        .on('.brand-version', { element: element => { element.setInnerContent('v.' + version); } })
        .transform(new Response(response.body, { status: response.status, headers }));
    }
    return new Response(response.body, { status: response.status, headers });
  }
  throw new HttpError(404, 'not_found');
}

export default {
  async scheduled(_event, env) { await cleanup(env); await cleanupTraffic(env); await checkXrayRelease(env); },
  async fetch(request, env) {
    const url = new URL(request.url);
    const local = localMode(url, env);
    try {
      if (url.pathname === '/healthz' && request.method === 'GET'
        && (local || url.hostname === env.ADMIN_HOST || url.hostname === env.PUBLIC_HOST)) return reply({ ok: true });
      const publicPath = url.pathname.startsWith('/sub/') || url.pathname.startsWith('/api/v1/agent/') || url.pathname.startsWith('/api/v1/enroll/');
      if (url.hostname === env.PUBLIC_HOST || (local && publicPath)) return await publicRoutes(request, url, env);
      if (url.hostname === env.ADMIN_HOST || local) return await adminRoutes(request, url, env);
      throw new HttpError(404, 'not_found');
    } catch (error) {
      if (error instanceof HttpError) {
        const headers = local && error.code === 'login_required'
          ? { 'WWW-Authenticate': 'Basic realm="xrpanel local"' } : undefined;
        return reply({ error: error.code }, error.status, headers);
      }
      return reply({ error: 'service_unavailable' }, 503);
    }
  },
} satisfies ExportedHandler<Env>;
