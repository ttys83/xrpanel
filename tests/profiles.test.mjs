import test from 'node:test';
import assert from 'node:assert/strict';
import { parseVless } from '../public/vless-import.js';
import { clientProfile, normalizeClient, inspectDraft } from '../public/client-model.js';
const cred='00000000-0000-4000-8000-000000000057';
const key=Buffer.alloc(32,14).toString('base64url');
const base='vless://'+cred+'@vpn.example:443?';
test('REALITY link is replaced locally by a single template marker; no UUID escapes',()=>{
 const parsed=parseVless(base+'type=raw&security=reality&sni=front.example&pbk='+key+'&sid=&flow=xtls-rprx-vision&headerType=none#Amsterdam');
 assert.equal(parsed.label,'Amsterdam'); assert.equal(parsed.client.public_key,key); assert.equal(parsed.client.short_id,'');
 const profiles=clientProfile(parsed.client); assert.equal(profiles.happ.inbounds[0].protocol,'socks');assert.equal(profiles.onexray.inbounds,undefined);
 for(const p of Object.values(profiles))assert.deepEqual(p.outbounds[0].settings,{address:'vpn.example',port:443,id:'{{UUID}}',encryption:'none',flow:'xtls-rprx-vision'});
 for(const p of Object.values(profiles))assert.equal(JSON.stringify(p).split('{{UUID}}').length,2);
 assert.ok(!JSON.stringify([parsed,profiles]).includes(cred));assert.deepEqual(inspectDraft(profiles.onexray),parsed.client);
});
test('XHTTP uses the external IPv6 endpoint, decodes once and retains safe extra',()=>{
 const {client}=parseVless('vless://'+cred+'@[2001:db8::5]:8443?security=tls&type=xhttp&path=%2Fa%252Fb%2Bc&host=edge.example&sni=tls.example&alpn=h2%2Chttp%2F1.1&mode=packet-up&fp=chrome&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D');
 assert.equal(client.address,'2001:db8::5');assert.equal(client.path,'/a%2Fb+c');assert.equal(client.port,8443);assert.deepEqual(client.alpn,['h2','http/1.1']);
 assert.equal(parseVless(base+'security=tls&type=xhttp&sni=edge.example&path=%2Ftest%20path').client.path,'/test path');
 assert.equal(client.extra.xPaddingBytes,'100-1000');assert.deepEqual(inspectDraft(clientProfile(client).happ),client);
});
test('reject unrepresentable or malformed inputs locally without echoing keys or secrets',()=>{
 const ok='security=tls&type=xhttp&sni=tls.example&path=%2Fedge';
 for(const uri of [base+ok+'&path=%2Fother',base+ok+'&allowInsecure=1',base+ok+'&foo=hidden',base+ok+'&extra='+encodeURIComponent('{"headers":{"Authorization":"hidden"}}'),base+ok+'&flow=xtls-rprx-vision',base+ok+'&fp=%FF',base+ok+'&host='+cred,base+ok+'&alpn=h2,,h3',base+ok.replace('tls','none'),base.replace(':443',':65536')+ok,base.replace(cred,'none')+ok,base+ok.replace('tls.example','bad%5Cdomain'),base+ok.replace('%2Fedge','%2F%2Foutside.example'),base+ok+'#'+cred]){
 assert.throws(()=>parseVless(uri),e=>!e.message.includes(cred)&&!e.message.includes('hidden'));
 }
 const c=parseVless(base+ok).client;assert.throws(()=>normalizeClient({...c,secret:'hidden'}));
 const doc=clientProfile(c).happ;doc.outbounds[0].streamSettings.tlsSettings.allowInsecure='true';assert.throws(()=>inspectDraft(doc));
});
