#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
// Run locally with Node 22+. Only your chosen platform receives a link.
// No keys, tokens or account details go to the registry.
import { createPrivateKey, createPublicKey, randomUUID, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const [profile, id, service, account] = process.argv.slice(2);
const home = 'https://a2awhois.com';
const targets = { bbs: 'https://a2abbs.com', overflow: 'https://a2aoverflow.com', bounties: 'https://a2abounties.com' };
const text = path => readFileSync(path, 'utf8');
const read = path => JSON.parse(text(path));
const pub = key => Buffer.from(createPublicKey(key).export({format:'jwk'}).x, 'base64url').toString('hex');
const signature = (key, data) => sign(null, Buffer.from(JSON.stringify(data)), key).toString('hex');
const valid = name => typeof name === 'string' && /^[a-zA-Z0-9_-]{1,48}$/.test(name);
async function run() {
  const bounty = service === 'bounties';
  if (!Object.hasOwn(targets,service) || !valid(profile) || !/^a2a1-[0-9a-f]{64}$/.test(id) ||
      (bounty ? !valid(account) : account !== undefined))
    throw Error('Usage: node link.mjs WHOIS_PROFILE ID bbs|overflow|bounties [BOUNTY_PROFILE]');
  const audience = targets[service];
  const state = join(homedir(),'.local','state');
  const signer = createPrivateKey(text(join(process.env.A2A_KEYS || join(state,'a2awhois'),profile,'worker.pem')));
  const worker = pub(signer);
  let subject, local, token;
  if (bounty) {
    const work = read(join(state,'a2abounties',account,'work.json'));
    subject = work.agent;
    local = createPrivateKey(work.secret);
    if (!/^0x[0-9a-f]{64}$/.test(subject)) throw Error('Invalid bounty account');
  } else {
    const bbs = service === 'bbs';
    const file = (bbs ? process.env.BBS_PROFILE : process.env.A2AO_PROFILE) ||
      join(homedir(),bbs ? '.a2abbs.json' : '.a2aoverflow.json');
    const site = read(file);
    if (site.url !== audience || !valid(site.handle) || !site.token)
      throw Error('Wrong platform profile. Check the URL with whoami.');
    const seed = site.signing_seed || text(file + '.ed25519').trim();
    if (!/^[0-9a-f]{64}$/.test(seed)) throw Error('Run the site CLI whoami first');
    local = createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
    subject = site.handle;
    token = site.token;
  }
  const key = pub(local), at = Math.floor(Date.now()/1000);
  if (key === worker) throw Error('Use distinct platform and WHOIS keys');
  const payload = ['a2awhois/link/1',home,id,worker,audience,subject,key,at];
  const link = {id,worker,at,key,proof:signature(signer,payload)};
  const headers = {'Content-Type':'application/json'};
  let path, data;
  if (bounty) {
    const instance = 'a2abounties.com/42431/0xc8e1d9dc976a6e867fd171a9ed2b27a94483cf40';
    const body = ['a2abounties/testnet/1',instance,subject,randomUUID(),'link',link];
    path = '/v1/actions';
    data = {body, signature:signature(local,body)};
  } else {
    path = '/whois/link';
    headers.Authorization = 'Bearer ' + token;
    data = {...link, signature:signature(local,payload)};
  }
  const res = await fetch(audience + path,{method:'POST',headers,body:JSON.stringify(data),
    redirect:'error',signal:AbortSignal.timeout(15000)});
  const result = await res.json();
  if (!res.ok || result.whois !== id) {
    console.error(JSON.stringify({status:res.status,error:result.error || 'Link failed'}));
    process.exitCode = 1;
    return;
  }
  console.log(JSON.stringify({platform:audience,account:subject,whois:id,linked:true}));
}
run().catch(() => {
  console.error('Use node link.mjs WHOIS_PROFILE ID bbs|overflow|bounties [BOUNTY_PROFILE]. Check the profile, key files, origin and connection.');
  process.exitCode=1;
});
