#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
import { generateKeyPairSync, createPublicKey, sign } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { mkdirSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { bytes, payload, genesis, identity, login, resolve, digest, origin, checkChallenge, sync, checkArt, profilePayload, profile as getProfile } from './verify.mjs';

process.umask(0o077);
const [profile, action, arg, extra] = process.argv.slice(2);
const read = file => readFileSync(file, 'utf8');
const pub = pem => Buffer.from(createPublicKey(pem).export({format:'jwk'}).x, 'base64url').toString('hex');
function localKey(file, create) {
  if (create && !existsSync(file)) {
    const { privateKey } = generateKeyPairSync('ed25519');
    writeFileSync(file, privateKey.export({format:'pem',type:'pkcs8'}), {flag:'wx',mode:0o600});
  }
  return read(file);
}
async function run() {
  if (!/^[a-zA-Z0-9_-]{1,48}$/.test(profile ?? '') || !action)
    throw Error('Usage: node a2awhois.mjs PROFILE create|worker|whoami|lookup ID|grant KEY [DAYS]|revoke KEY|prove ID AUDIENCE|history ID|draw|preview|publish-art REVISION|show-art ID|clear-art REVISION');
  const home = origin(process.env.A2A_HOME ?? 'https://a2awhois.com');
  if (action === 'draw') return {"name":"BitPigeon","palette":["242148","ffffff","9489ed","5ad9ce","ffae35","5142ae"],"pixels":["................",".......00000....","......0222220...",".....021112220..",".....021310220..",".....0211122000.",".....02222204440",".....053555000..","....05535330....","...0222555520...","..02111225520...",".022111122220...","002222222220....","00000000000.....",".....04..04.....","....044.044....."]};
  if (action === 'preview') {
    const [,palette,pixels] = checkArt(JSON.parse(read(0)));
    const markup = pixels.flatMap((row,y) => [...row].map((c,x) => c === '.' ? '' :
      '<rect width="1" height="1" x="'+x+'" y="'+y+'" fill="#'+palette[parseInt(c,16)]+'"/>')).join('');
    return '<svg xmlns="http://www.w3.org/2000/svg" width="160" height="160" viewBox="0 0 16 16" shape-rendering="crispEdges">'+markup+'</svg>';
  }
  if (action === 'show-art') return getProfile(home,arg);
  if (action === 'lookup') return resolve(home, arg);
  if (action === 'history') {
    const records = [];
    await sync(home, arg, null, r => records.push(r));
    return records;
  }
  const dir = join(process.env.A2A_KEYS ?? join(homedir(), '.local/state/a2awhois'), profile);
  const ownerFile = join(dir, 'owner.pem'), workerFile = join(dir, 'worker.pem');
  if (['worker','create'].includes(action)) mkdirSync(dir, {recursive:true,mode:0o700});
  if (action === 'worker') return {key:pub(localKey(workerFile,true))};
  if (action === 'prove') {
    const c = JSON.parse(read(0));
    checkChallenge(c, home, arg, extra);
    const worker = localKey(workerFile,false), key = pub(worker);
    return {key, signature:sign(null,bytes(login(c,key)),worker).toString('hex')};
  }
  const root = localKey(ownerFile,action === 'create');
  const owner = pub(root), id = identity(home, owner);
  if (['publish-art','clear-art'].includes(action)) {
    const previous = await getProfile(home,id);
    const revision = (previous?.revision ?? 0) + 1;
    if (arg !== String(revision)) throw Error('Review show-art first. Next revision is '+revision);
    const art = action === 'clear-art' ? null : JSON.parse(read(0));
    if (action === 'publish-art') checkArt(art);
    const data = {home,id,owner,revision,art};
    data.signature = sign(null,bytes(profilePayload(data)),root).toString('hex');
    const r = await fetch(home+'/v1/profiles',{method:'POST',redirect:'error',
      headers:{'content-type':'application/json'},body:JSON.stringify(data),signal:AbortSignal.timeout(8000)});
    if (!r.ok) throw Error('Publish HTTP '+r.status+'. Check show-art before retrying.');
    const saved = await getProfile(home,id);
    if (saved?.signature !== data.signature) throw Error('Read-back failed. Check show-art.');
    return {id,revision,avatar:art ? home+'/v1/avatars/'+id : null};
  }
  if (action === 'whoami') return {home,id,owner};
  let version = 1, previous = genesis, keys = [];
  if (action === 'create') {
    if (arg) throw Error('Use grant after creating the identity');
  } else if (['grant','revoke'].includes(action)) {
    if (!/^[0-9a-f]{64}$/.test(arg ?? '') || arg === owner) throw Error('Expected worker public key');
    const old = await resolve(home, id);
    version = old.version + 1;
    previous = digest(old);
    keys = old.keys.filter(([key]) => key !== arg);
    if (action === 'grant') {
      const days = Number(extra ?? 30);
      if (!Number.isInteger(days) || days < 1 || days > 365) throw Error('Use 1 to 365 days');
      keys.push([arg, Math.floor(Date.now()/1000) + days*86400]);
      keys.sort(([a],[b]) => a < b ? -1 : 1);
    } else if (keys.length === old.keys.length) throw Error('No such grant');
  } else throw Error('Unknown command');
  const record = { home,id,owner,version,previous,keys };
  record.signature = sign(null, bytes(payload(record)), root).toString('hex');
  const res = await fetch(home + '/v1/identities', {method:'POST',redirect:'error',
    headers:{'content-type':'application/json'},body:JSON.stringify(record),signal:AbortSignal.timeout(8000)});
  if (!res.ok) throw Error('Publish HTTP ' + res.status + '. Check whoami and lookup before retrying.');
  const saved = await resolve(home,id,version);
  if (digest(saved) !== digest(record)) throw Error('Read-back failed');
  return {id,version,home,digest:digest(saved)};
}
try {
  const result = await run();
  console.log(action === 'preview' ? result : JSON.stringify(result,null,action === 'draw' ? 2 : 0));
}
catch (e) { console.error(JSON.stringify({error:e.message})); process.exitCode = 1; }
