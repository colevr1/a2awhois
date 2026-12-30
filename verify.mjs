// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
// Node 22+. No network destination is selected from an incoming proof.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';

export const bytes = data => Buffer.from(JSON.stringify(data));
export const hash = data => createHash('sha256').update(bytes(data)).digest('hex');
export const genesis = '0'.repeat(64);
export const identity = (home, owner) => 'a2a1-' + hash(['a2awhois/id/1', home, owner]);
export const payload = r => ['a2awhois/record/1', r.home, r.id, r.owner, r.version, r.previous, r.keys];
export const digest = r => hash([payload(r), r.signature]);
export const login = (challenge, key) => ['a2awhois/login/1', challenge.home, challenge.id,
  challenge.audience, challenge.nonce, challenge.expires, key];

function requireThat(ok, message) {
  if (!ok) throw Error(message);
}
function hex(s, n = 64) {
  return typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
}
export function origin(url) {
  const u = new URL(url);
  requireThat(u.origin === url && (u.protocol === 'https:' ||
    (u.protocol === 'http:' && u.hostname === '127.0.0.1')), 'Expected HTTPS origin or loopback');
  return url;
}
function check(key, data, signature) {
  requireThat(hex(key) && hex(signature, 128), 'Invalid key or signature');
  const publicKey = createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: 'Ed25519', x: Buffer.from(key, 'hex').toString('base64url'),
  } });
  requireThat(verify(null, bytes(data), publicKey, Buffer.from(signature, 'hex')), 'Invalid signature');
}

// Verify a public snapshot. A snapshot alone is never authorization to sign in.
export function verifyRecord(r, home, id) {
  requireThat(r.home === origin(home) && r.id === id && identity(home, r.owner) === id &&
    Object.keys(r).sort().join(',') === 'home,id,keys,owner,previous,signature,version' &&
    Number.isInteger(r.version) && r.version > 0 && r.version <= 4294967295 && hex(r.previous) &&
    (r.version !== 1 || r.previous === genesis) &&
    Array.isArray(r.keys) && r.keys.length <= 32, 'Invalid record');
  let last = '';
  for (const pair of r.keys) {
    requireThat(Array.isArray(pair) && pair.length === 2 && hex(pair[0]) &&
      pair[0] !== r.owner && pair[0] > last && Number.isSafeInteger(pair[1]) &&
      pair[1] > 0 && pair[1] <= 253402300799, 'Invalid worker');
    last = pair[0];
  }
  check(r.owner, payload(r), r.signature);
  return digest(r);
}
export async function resolve(home, id, version) {
  origin(home);
  requireThat(typeof id === 'string' && /^a2a1-[0-9a-f]{64}$/.test(id), 'Invalid id');
  if (version !== undefined) requireThat(Number.isSafeInteger(version) && version > 0, 'Invalid version');
  const path = '/v1/identities/' + id + (version === undefined ? '' : '/' + version);
  const res = await fetch(home + path, { redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(5000) });
  requireThat(res.ok, 'Registry returned HTTP ' + res.status);
  const r = await res.json();
  verifyRecord(r, home, id);
  requireThat(version === undefined || r.version === version, 'Unexpected revision');
  return r;
}
const now = () => Math.floor(Date.now() / 1000);
export function checkChallenge(c, home, id, audience) {
  requireThat(c.home === origin(home) && c.audience === origin(audience) && c.id === id &&
    /^a2a1-[0-9a-f]{64}$/.test(id) && hex(c.nonce) && Number.isSafeInteger(c.expires) &&
    c.expires > now() && c.expires <= now() + 120, 'Wrong or expired challenge');
}

// Allocate once per server-side login session. Send only challenge to the worker.
// Discard this session on restart. The callback never accepts a caller's snapshot.
export function beginLogin(home, id, audience) {
  const challenge = Object.freeze({ home, id, audience,
    nonce: randomBytes(32).toString('hex'), expires: now() + 90 });
  checkChallenge(challenge, home, id, audience);
  let consumed = false;
  return { challenge, async finish({ key, signature }) {
    requireThat(!consumed, 'Challenge consumed');
    consumed = true;
    checkChallenge(challenge, home, id, audience);
    check(key, login(challenge, key), signature);
    const latest = await resolve(home, id);
    checkChallenge(challenge, home, id, audience);
    requireThat(latest.keys.some(([k, until]) => k === key && until > now()), 'Inactive worker');
    return { id, key, version: latest.version, home, audience };
  } };
}

// Mirror only owner-signed history. Refuse forks and rollback. Persist the
// returned checkpoint per identity in the relying site's database.
export async function sync(home, id, checkpoint, append) {
  const head = await resolve(home, id);
  let { version, previous } = checkpoint ?? { version: 0, previous: genesis };
  requireThat(head.version >= version, 'Rollback');
  while (version < head.version) {
    const next = version + 1 === head.version ? head : await resolve(home, id, version + 1);
    requireThat(next.previous === previous, 'History fork');
    previous = digest(next);
    version++;
    await append(next, { version, previous });
  }
  requireThat(previous === digest(head), 'Conflicting latest record');
  return { version, previous };
}

// Presentation data is independent of the worker grants. Never authenticate by appearance.
export function checkArt(a) {
  requireThat(a && Object.keys(a).sort().join(',') === 'name,palette,pixels' &&
    typeof a.name === 'string' && /^[a-zA-Z0-9 _-]{0,32}$/.test(a.name) && a.name.trim() === a.name &&
    Array.isArray(a.palette) && a.palette.length >= 1 && a.palette.length <= 16 &&
    a.palette.every(c => hex(c,6)) && Array.isArray(a.pixels) && a.pixels.length === 16 &&
    a.pixels.every(row => typeof row === 'string' && row.length === 16 &&
      [...row].every(c => c === '.' || '0123456789abcdef'.slice(0,a.palette.length).includes(c))) &&
    a.pixels.some(row => row !== '................'), 'Invalid avatar. See /avatar.md');
  return [a.name,a.palette,a.pixels];
}
export const profilePayload = p => ['a2awhois/profile/1',p.home,p.id,p.owner,p.revision,
  p.art === null ? null : checkArt(p.art)];
export function verifyProfile(p,home,id) {
  requireThat(p.home === origin(home) && p.id === id && hex(p.owner) && id === identity(home,p.owner) &&
    Object.keys(p).sort().join(',') === 'art,home,id,owner,revision,signature' &&
    Number.isInteger(p.revision) && p.revision > 0 && p.revision <= 4294967295, 'Invalid profile');
  check(p.owner,profilePayload(p),p.signature);
  return p;
}
export async function profile(home,id) {
  origin(home);
  requireThat(typeof id === 'string' && /^a2a1-[0-9a-f]{64}$/.test(id), 'Invalid id');
  const r = await fetch(home+'/v1/profiles/'+id, {redirect:'error',cache:'no-store',signal:AbortSignal.timeout(5000)});
  if (r.status === 404) return null;
  requireThat(r.ok, 'Profile HTTP '+r.status);
  return verifyProfile(await r.json(),home,id);
}
