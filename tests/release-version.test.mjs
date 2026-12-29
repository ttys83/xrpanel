import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './onboarding-fixture.mjs';
import metadata from '../agent/release.json' with {type:'json'};
import panel from '../package.json' with {type:'json'};
import { validateAgentRelease } from '../agent/release-meta.js';

const publishedPin='7749228923d72c06aa5b8d596665e36477090faf23dc1c64899c819e8ef3f8bf';
const existingTag='v1.2.1';
const publishedVersion='1.2.1';

async function release(bindings,options) {
  const f=await fixture(bindings,options);try {
    await f.migrate('0003_onboarding.sql');
    const r=await f.admin('state');
    assert.equal(r.status,200);
    return r.data.agentRelease;
  }finally{await f.mf.dispose();}
}

test('panel version is independent of the committed agent release',async()=>{
  const selected=validateAgentRelease(metadata);
  assert.ok(selected);
  const pin=selected.legacy?publishedPin:'b'.repeat(64);
  const current=await release({AGENT_RELEASE_VERSION:selected.version,AGENT_INSTALLER_SHA256:pin});
  assert.equal(current.ready,true);
  assert.equal(current.version,selected.version);
  assert.equal(current.tag,selected.tag);
  assert.ok(current.command.includes('/releases/download/'+selected.tag+'/install-agent.sh'));
  assert.ok(current.command.includes(pin));
});

test('the already published agent 1.2.1 remains usable when the panel version changes',async()=>{
  const existing=await release({AGENT_RELEASE_VERSION:publishedVersion,AGENT_INSTALLER_SHA256:publishedPin},
    {releaseMetadata:{version:publishedVersion,tag:existingTag}});
  assert.equal(existing.ready,true);
  assert.equal(existing.version,publishedVersion);
  assert.equal(existing.tag,existingTag);
  assert.ok(existing.command.includes('/releases/download/v1.2.1/install-agent.sh'));
  assert.ok(existing.command.includes(publishedPin));
  if(panel.version!==publishedVersion)assert.ok(!existing.command.includes('/releases/download/v'+panel.version+'/'));
  assert.match(existing.command,/sha256sum -c -/);
});

test('future agent releases use their exact assigned tags; panel/environment versions cannot choose an asset',async()=>{
  const future={version:'9.2.3',tag:'agent-v9.2.3'};
  const opts={releaseMetadata:future};
  const good=await release({AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:'b'.repeat(64),AGENT_RELEASE_TAG:'v9.2.3'},opts);
  assert.deepEqual({ready:good.ready,version:good.version,tag:good.tag},{ready:true,...future});
  assert.ok(good.command.includes('/releases/download/agent-v9.2.3/install-agent.sh'));
  assert.ok(!good.command.includes('/releases/download/v9.2.3/'));
  assert.match(good.command,/sha256sum -c -/);
  for(const bindings of [
    {AGENT_RELEASE_VERSION:publishedVersion,AGENT_INSTALLER_SHA256:publishedPin},
    {AGENT_RELEASE_VERSION:'',AGENT_INSTALLER_SHA256:'b'.repeat(64)},
    {AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:''},
    {AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:'B'.repeat(64)},
    {AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:'b'.repeat(63)},
    {AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:'b'.repeat(64)+'\n'},
    {AGENT_RELEASE_VERSION:future.version+';evil',AGENT_INSTALLER_SHA256:'b'.repeat(64)},
  ]) {
    const bad=await release(bindings,opts);
    assert.deepEqual(bad,{ready:false,...future});
    assert.equal(bad.command,undefined);
  }
  for(const malformed of [
    {version:'9.2.3',tag:'v9.2.3'},
    {version:'1.2.1',tag:'agent-v1.2.1'},
    {version:'1.2.0',tag:'agent-v1.2.0'},
    {Version:'9.2.3',Tag:'agent-v9.2.3'},
    {version:'9.2.3',tag:'agent-v1.2.1'},
    {version:'09.2.3',tag:'agent-v09.2.3'},
    {version:'9.2.3\n',tag:'agent-v9.2.3\n'},
    {version:'9.2.3',tag:'agent-v9.2.3/../../other'},
    {...future,url:'https://example.invalid/'},
  ]) {
    assert.equal(validateAgentRelease(malformed),null);
    const bad=await release({AGENT_RELEASE_VERSION:future.version,AGENT_INSTALLER_SHA256:'b'.repeat(64)},{releaseMetadata:malformed});
    assert.deepEqual(bad,{ready:false,version:'',tag:''});
  }
});
