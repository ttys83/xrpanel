import {fixture} from './onboarding-fixture.mjs';
import {writeFile} from 'node:fs/promises';
const f=await fixture();await f.migrate('0003_onboarding.sql');
await writeFile(process.argv[2],f.origin);
await new Promise(r=>process.on('SIGTERM',r));await f.mf.dispose();
