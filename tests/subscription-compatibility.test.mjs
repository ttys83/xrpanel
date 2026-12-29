import assert from 'node:assert/strict';
import test from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fixture, token, digest, descriptor, client } from './onboarding-fixture.mjs';
import {clientProfile} from '../public/client-model.js';

const run = promisify(execFile);

// OneXray Remnawave validates each full profile with XrayValidation.raw.
// Its validation projection replaces the platform TUN with local SOCKS so tests
// don't require /dev/net/tun or netlink; the provider's outbound remains intact.
async function acceptedBy(core, profiles) {
  const dir = await mkdtemp(path.join(tmpdir(), 'xrpanel-wire-'));
  const accepted = [], rejected = [];
  try {
    for (const [i, profile] of profiles.entries()) {
      const validation = structuredClone(profile);
      validation.inbounds = validation.inbounds?.map(inbound => inbound.protocol === 'tun' ? {
        ...inbound, protocol:'socks', listen:'127.0.0.1', port:1080, settings:{auth:'noauth',udp:true},
      } : inbound);
      const config = path.join(dir, i + '.json');
      await writeFile(config, JSON.stringify(validation), { mode:0o600 });
      try {
        await run(core, ['run', '-test', '-config', config]);
        accepted.push(profile.remarks);
      } catch (error) {
        rejected.push({ remarks:profile.remarks, diagnostic:String(error.stdout ?? '') + String(error.stderr ?? '') });
      }
    }
    return {accepted,rejected};
  } finally { await rm(dir, {recursive:true,force:true}); }
}

test('existing routed OneXray user receives three old flat nodes and an already-persisted 1.2.0 wizard node on current Xray', async () => {
  const f = await fixture();
  try {
    await f.migrate('0003_onboarding.sql');
    const old = [];
    // The existing working profiles use flat VLESS settings; preserve them verbatim.
    for (let i=1;i<=3;i++) {
      const profile = { outbounds:[{ tag:'proxy', protocol:'vless',
        settings:{ address:'old-'+i+'.example', port:443, id:'{{UUID}}', encryption:'none' },
        streamSettings:{ network:'xhttp', security:'tls', tlsSettings:{serverName:'edge.example'},
          xhttpSettings:{path:'/old-'+i,mode:i===2?'packet-up':'auto'} },
      }] };
      const n = await f.admin('nodes','POST',{ label:'old-'+i, inbound:'inside', transport:'xhttp', onexray:profile,happ:profile });
      assert.equal(n.status, 201);
      old.push(n.data);
    }
    const route = await f.admin('routes','POST',{name:'route enabled',domains:['example.org'],ips:['192.0.2.0/24'],geosite:[],geoip:[]});
    assert.equal(route.status,201);
    const input={name:'existing user',enabled:true,expires_at:null,route_set_id:route.data.id,nodes:old.map(n=>n.id)};
    const create=await f.admin('users','POST',input);
    assert.equal(create.status,201);
    const u=create.data;
    const sub = (format='onexray')=>f.request('/sub/'+u.token+'?format='+format);
    const entry = async n=>(await f.request('/api/v1/agent/state','GET',undefined,n.key)).data.entries.find(a=>a.user_id===u.id);
    const ready = async (n,e)=>f.request('/api/v1/agent/report','POST',{entries:[{user_id:u.id,version:e.version,status:'ready'}]},n.key);
    const credentials = new Map();
    for(const n of old) {
      const e=await entry(n); credentials.set(n.id,e.uuid);
      assert.deepEqual((await ready(n,e)).data.applied,[true]);
    }
    const before=(await sub()).data; assert.equal(before.length,3);

    const inv=(await f.admin('enrollments','POST',{mode:'auto'})).data;
    const key=token(), attempt=token(), routeId='enrollments/'+inv.id;
    assert.equal((await f.pub('claim',{key_hash:digest(key),attempt_hash:digest(attempt),descriptor},inv.secret)).status,200);
    let view=(await f.admin(routeId)).data;
    // Exact 1.2.0 persisted wizard format, including absent XHTTP mode.
    // Provide the historical generated template explicitly; 1.2.1 must also
    // repair nodes already enrolled before the fix, without touching D1.
    const normalized={...client,address:'new.example'};delete normalized.mode;
    const oldGenerated={outbounds:[{tag:'proxy',protocol:'vless',
      settings:{vnext:[{address:normalized.address,port:normalized.port,users:[{id:'{{UUID}}',encryption:'none'}]}]},
      streamSettings:{network:'xhttp',security:'tls',tlsSettings:{serverName:normalized.sni,alpn:normalized.alpn},xhttpSettings:{path:normalized.path}}
    }]};
    const oldHapp={...structuredClone(oldGenerated),inbounds:[{tag:'mixed',listen:'127.0.0.1',port:10808,protocol:'socks',settings:{udp:true}}]};
    const patch=await f.admin(routeId,'PATCH',{revision:view.revision,client:normalized,label:'new-4',onexray:oldGenerated,happ:oldHapp});
    assert.equal(patch.status,200);view=patch.data;assert.equal(view.status,'ready');
    const approved=await f.admin(routeId+'/approve','POST',{revision:view.revision});
    assert.equal(approved.status,200);
    const fresh={id:approved.data.node_id,key};
    assert.equal((await f.request('/api/v1/agent/report','POST',{entries:[]},key)).status,200);
    assert.equal((await f.admin('users/'+u.id,'PATCH',{...input,version:1,nodes:[...input.nodes,fresh.id]})).status,200);
    // A selected, but not confirmed assignment must still be withheld.
    assert.deepEqual((await sub()).data,before);
    const e=await entry(fresh); credentials.set(fresh.id,e.uuid);
    assert.deepEqual((await ready(fresh,{...e,version:e.version-1})).data.applied,[false]);
    assert.deepEqual((await sub()).data,before);
    assert.deepEqual((await ready(fresh,e)).data.applied,[true]);
    const snapshot=async()=>Promise.all(['nodes','users','assignments','route_sets','audit'].map(t=>f.db.prepare('select * from '+t).all().then(r=>r.results)));
    const storedBefore=await snapshot();

    for(const format of ['onexray','happ']) {
      const response=await sub(format);
      assert.equal(response.status,200);
      assert.equal(response.data.length,4,'all four profiles pass Worker access gating');
      assert.match(response.headers.get('Cache-Control'),/no-store/);
      const modern=process.env.XRPANEL_TEST_XRAY_MODERN;
      const older=process.env.XRPANEL_TEST_XRAY;
      for(const core of [older,modern].filter(Boolean)) {
        const result=await acceptedBy(core,response.data);
        console.log('core',path.basename(core),'format',format,'accepted',result.accepted.length,'of',response.data.length);
        assert.equal(result.accepted.length,4,JSON.stringify(result.rejected));
      }
      const newest=response.data.find(p=>p.remarks==='xrpanel | new-4');
      const {settings,streamSettings}=newest.outbounds[0];
      assert.deepEqual(settings,{address:normalized.address,port:normalized.port,id:e.uuid,encryption:'none'});
      assert.deepEqual(streamSettings,oldGenerated.outbounds[0].streamSettings);
      assert.deepEqual(newest.routing.rules.map(r=>r.domain??r.ip),[['domain:example.org'],['192.0.2.0/24']]);
      assert.equal(newest.outbounds[1].protocol,'freedom');
      const prior=response.data.filter(p=>p.remarks!=='xrpanel | new-4');
      if(format==='onexray')assert.deepEqual(prior,before);
      assert.deepEqual(new Set(response.data.map(p=>p.outbounds[0].settings.id)),new Set(credentials.values()));
    }
    const native=await fetch(f.origin+'/sub/'+u.token+'?format=happ-native');
    assert.equal(native.status,200);const lines=(await native.text()).trim().split('\n').filter(l=>l.startsWith('vless://'));
    assert.equal(lines.length,4);assert.ok(lines.some(l=>l.startsWith('vless://'+e.uuid+'@new.example:443')));
    const links=(await f.admin('users/'+u.id+'/link')).data.vless;assert.equal(links.length,4);
    assert.ok(links.some(l=>l.url.startsWith('vless://'+e.uuid+'@new.example:443')));
    assert.deepEqual(await snapshot(),storedBefore,'subscription rendering never writes D1 or rotates credentials');
    // Revoke only the new node; preserve all three old profiles.
    assert.equal((await f.admin('users/'+u.id,'PATCH',{...input,version:2})).status,200);
    assert.deepEqual((await sub()).data,before);
    assert.deepEqual((await ready(fresh,e)).data.applied,[false]);
    assert.deepEqual((await sub()).data,before);
  } finally {await f.mf.dispose();}
});

test('legacy manually edited settings retain the effective account, endpoint, transport and extensions', async () => {
  const f=await fixture();try {
    await f.migrate('0003_onboarding.sql');
    const template={outbounds:[{tag:'custom-proxy',protocol:'vless',
      settings:{port:100,flow:'xtls-rprx-vision',encryption:'ignored-by-legacy',level:99,
        customSetting:true,vnext:[{address:'effective.example',port:8443,users:[{
          id:'{{UUID}}',encryption:'none',level:2,testpre:1,address:'ignored.example',port:1111,
          vnext:null,
        }]}]},
      streamSettings:{network:'xhttp',security:'tls',tlsSettings:{serverName:'edge.example',alpn:['h2']},
        xhttpSettings:{path:'/mixed',mode:'packet-up',extra:{xPaddingBytes:'100-1000'}}},
      mux:{enabled:false},
    }]};
    const copy=structuredClone(template);delete copy.outbounds[0].settings.vnext;
    copy.outbounds[0].settings={address:'flat.example',port:443,id:'{{UUID}}',encryption:'none',vnext:null};
    const nodes=[];
    for(const [label,p] of [['legacy-manual',template],['flat-null',copy]]) {
      const r=await f.admin('nodes','POST',{label,inbound:'inside',transport:'xhttp',onexray:p,happ:p});
      assert.equal(r.status,201);nodes.push(r.data);
    }
    const u=(await f.admin('users','POST',{name:'manual',enabled:true,expires_at:null,nodes:nodes.map(n=>n.id)})).data;
    const ids=[];
    for(const n of nodes) {
      const e=(await f.request('/api/v1/agent/state','GET',undefined,n.key)).data.entries[0];ids.push(e.uuid);
      assert.deepEqual((await f.request('/api/v1/agent/report','POST',{entries:[{user_id:u.id,version:e.version,status:'ready'}]},n.key)).data.applied,[true]);
    }
    for(const format of ['onexray','happ']) {
      const out=await f.request('/sub/'+u.token+'?format='+format);assert.equal(out.status,200);
      const old=out.data.find(p=>p.remarks.endsWith('legacy-manual')).outbounds[0];
      assert.deepEqual(old.settings,{address:'effective.example',port:8443,id:ids[0],encryption:'none',level:2,testpre:1,customSetting:true});
      assert.deepEqual(old.streamSettings,template.outbounds[0].streamSettings);
      assert.deepEqual(old.mux,template.outbounds[0].mux);
      assert.equal(old.tag,'custom-proxy');
      const flat=out.data.find(p=>p.remarks.endsWith('flat-null')).outbounds[0];
      assert.deepEqual(flat.settings,{address:'flat.example',port:443,id:ids[1],encryption:'none'});
    }
    // Editing still returns exactly the saved representation, not a rewritten database row.
    const original=(await f.admin('nodes/'+nodes[0].id+'/config')).data.onexray;
    assert.deepEqual(original,template);
  }finally{await f.mf.dispose();}
});

test('new generated REALITY and XHTTP profiles use the current flat format on both cores', async () => {
  const xhttp={...client};delete xhttp.mode;
  const reality={transport:'reality',address:'192.0.2.7',port:9443,sni:'target.example',
    public_key:Buffer.alloc(32,42).toString('base64url'),short_id:'ab',flow:'xtls-rprx-vision'};
  const profiles=[];
  for(const input of [xhttp,reality]) {
    const generated=clientProfile(input);
    for(const [format,p] of Object.entries(generated)) {
      const expected={address:input.address,port:input.port,id:'{{UUID}}',encryption:'none',
        ...(input.flow?{flow:input.flow}:{})};
      assert.deepEqual(p.outbounds[0].settings,expected);
      p.outbounds[0].settings.id='00000000-0000-4000-8000-000000000057';
      p.remarks=input.transport+' '+format;
      profiles.push(p);
    }
  }
  for(const core of [process.env.XRPANEL_TEST_XRAY,process.env.XRPANEL_TEST_XRAY_MODERN].filter(Boolean)) {
    const result=await acceptedBy(core,profiles);
    assert.equal(result.accepted.length,4,JSON.stringify(result.rejected));
  }
});
