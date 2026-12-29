import metadata from '../agent/release.json' with {type:'json'};
import { validateAgentRelease } from '../agent/release-meta.js';

const release=validateAgentRelease(metadata);
const args=process.argv.slice(2);
if (!release) {
  console.error('Invalid agent/release.json: expected a version and its exact tag.');
  process.exit(1);
}
if (release.legacy) {
  console.error('The legacy agent release '+release.tag+' is already published; do not rebuild or overwrite it. Use a new agent version and agent-v tag.');
  process.exit(1);
}
if (!(args.length===0 || args.length===2 && args[0]==='--require-tag' && args[1]===release.tag)) {
  console.error('Agent tag must match agent/release.json exactly: '+release.tag);
  process.exit(1);
}
console.log(release.version+' '+release.tag);
