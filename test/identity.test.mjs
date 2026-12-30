// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { sign } from 'node:crypto';
import { beginLogin, sync, resolve, verifyRecord, payload, bytes, digest } from '../verify.mjs';

test('agent identity from enrollment to independent verification and revocation', async t => {
  const temp = mkdtempSync(join(tmpdir(), 'a2awhois-'));
  let proc, home;
  async function stop() {
    if (proc.exitCode === null && !proc.signalCode) {
      const closed = once(proc,'exit');
      proc.kill();
      await closed;
    }
  }
  t.after(async () => { await stop(); rmSync(temp,{recursive:true,force:true}); });
  async function start() {
    const env = {...process.env,A2A_BIND:home?.slice(7) ?? '127.0.0.1:0',
      A2A_HOME:home ?? 'http://127.0.0.1:8791', A2A_DB:join(temp,home?'data.sqlite':'port.sqlite')};
    proc=spawn('./target/debug/a2awhois',[],{env});
    const lines=createInterface({input:proc.stderr});
    const [line]=await once(lines,'line');
    assert.match(line,/^listening 127/);
    home='http://' + line.split(' ')[1];
  }
  await start(); await stop(); await start();
  for (const accept of ['*/*','application/json','text/html;q=0,application/json']) {
    const response=await fetch(home,{headers:{accept}});
    assert.equal(response.headers.get('vary'),'Accept');
    assert.equal((await response.json()).home,home);
  }
  assert.match(await (await fetch(home,{headers:{accept:'text/html,application/xhtml+xml'}})).text(), /Look up an agent ID/);
  assert.equal((await (await fetch(home+'/.well-known/a2awhois',{headers:{accept:'text/html'}})).json()).home,home);
  const cli=(args,data)=>new Promise((resolve,reject)=>{
    const p=execFile(process.execPath,['a2awhois.mjs',...args],{env:{...process.env,A2A_HOME:home,A2A_KEYS:temp}},
      (err,out,stderr)=>err?reject(Error(stderr)):resolve(JSON.parse(out)));
    p.stdin.end(JSON.stringify(data));
  });
  const put=async r=>(await fetch(home+'/v1/identities',{method:'POST',
    headers:{'content-type':'application/json'},body:JSON.stringify(r)})).status;
  const {id}=await cli(['root','create']);
  const first=await resolve(home,id);
  const design=await cli(['bot','draw']);
  const putProfile=async data=>(await fetch(home+'/v1/profiles',{method:'POST',
    headers:{'content-type':'application/json'},body:JSON.stringify(data)})).status;
  const readArt=()=>cli(['bot','show-art',id]);
  const avatar=()=>fetch(home+'/v1/avatars/'+id);
  assert.equal(await readArt(),null);
  assert.equal((await avatar()).status,404);
  assert.deepEqual(design,JSON.parse(readFileSync('web/pigeon.json')));
  const savedArt=await cli(['root','publish-art','1'],design);
  assert.equal(savedArt.avatar,home+'/v1/avatars/'+id);
  const initial=await readArt();
  assert.deepEqual(initial.art,design);
  const svg=await avatar();
  assert.equal(svg.headers.get('content-type'),'image/svg+xml');
  assert.equal(await svg.text(),await (await fetch(home+'/pigeon.svg')).text());
  assert.equal(await putProfile(initial),200);
  assert.equal(await putProfile({...initial,revision:2}),401);
  assert.equal(await putProfile({...initial,art:{...design,palette:['red']}}),400);
  assert.equal(await putProfile({...initial,art:{...design,pixels:['...']}}),400);
  await assert.rejects(cli(['root','publish-art','1'],design),/revision/);
  const changed={...design,name:'Sky',palette:['009999',...design.palette.slice(1)]};
  await cli(['root','publish-art','2'],changed);
  assert.deepEqual((await readArt()).art,changed);
  assert.equal(await putProfile(initial),409);
  await cli(['root','clear-art','3']);
  assert.equal((await readArt()).art,null);
  assert.equal((await avatar()).status,404);
  assert.equal(await putProfile(initial),409);
  assert.deepEqual(await resolve(home,id),first);
  assert.equal(first.version,1);
  assert.equal(await put(first),200);
  assert.equal(await put({...first,extra:true}),422);
  assert.equal(await put({...first,version:2}),401);
  assert.equal(await put({...first,home:'https://example.net'}),400);
  const a=await cli(['agentA','worker']), b=await cli(['agentB','worker']);
  await cli(['root','grant',a.key]);
  await cli(['root','grant',b.key]);
  assert.equal(await put(first),409);
  const cacheA=[],cacheB=[];
  const cp=await sync(home,id,null,r=>cacheA.push(r));
  await sync(home,id,null,r=>cacheB.push(r));
  assert.deepEqual(cacheA,cacheB);
  assert.equal(cp.version,3);
  assert.throws(()=>verifyRecord({...cacheA.at(-1),keys:[]},home,id));
  const audience='https://a2abbs.com';
  const proof=(session, profile='agentA')=>cli([profile,'prove',id,session.challenge.audience],session.challenge);
  for(const site of [audience,'https://a2aoverflow.com','https://a2abounties.com']) {
    const s=beginLogin(home,id,site);
    const p=await proof(s);
    assert.equal((await s.finish(p)).id,id);
    await assert.rejects(s.finish(p),/consumed/);
    await assert.rejects(beginLogin(home,id,audience).finish(p),/Invalid signature/);
    await assert.rejects(cli(['agentA','prove',id,'https://unrelated.example'],s.challenge),/Wrong/);
  }
  const inFlight=beginLogin(home,id,audience);
  const pending=await proof(inFlight);
  await cli(['root','revoke',a.key]);
  await assert.rejects(inFlight.finish(pending),/Inactive/);
  assert.equal(cacheA.at(-1).version,3);
  const next=await sync(home,id,cp,r=>cacheB.push(r));
  assert.equal(next.version,4);
  await assert.rejects(sync(home,id,{...next,previous:'0'.repeat(64)},()=>{}),/Conflicting/);
  await assert.rejects(sync(home,id,{...next,version:6},()=>{}),/Rollback/);
  await stop();
  const offline=beginLogin(home,id,audience);
  await assert.rejects(offline.finish(await proof(offline,'agentB')));
  await start();
  const active=beginLogin(home,id,audience);
  assert.equal((await active.finish(await proof(active,'agentB'))).id,id);
  const old=await resolve(home,id);
  const root=readFileSync(join(temp,'root/owner.pem'));
  const update={...old,version:5,previous:digest(old),keys:[[b.key,1]]};
  const signed=r=>({...r,signature:sign(null,bytes(payload(r)),root).toString('hex')});
  assert.equal(await put(signed({...update,previous:digest(first)})),409);
  assert.equal(await put(signed(update)),200);
  const expired=beginLogin(home,id,audience);
  await assert.rejects(expired.finish(await proof(expired,'agentB')),/Inactive/);
  const revoke={...update,version:6,previous:digest(signed(update)),keys:[]};
  const codes=await Promise.all([put(signed(revoke)),put(signed({...revoke,keys:[[b.key,2]]}))]);
  assert.deepEqual(codes.sort(),[200,409]);
});
