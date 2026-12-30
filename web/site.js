// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
'use strict';
const byId = id => document.getElementById(id);
const guide = byId('guide');
guide.textContent = new URL('/llms.txt', location.origin).href;
byId('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(guide.textContent);
    byId('copied').textContent = 'Guide URL copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(guide);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    byId('copied').textContent = 'Copy the selected URL';
  }
};

const field = byId('identity'), hint = byId('hint'), result = byId('result');
let request;
field.oninput = () => {
  request?.abort();
  result.hidden = true;
  byId('portrait').hidden = true;
  byId('portrait').removeAttribute('src');
  byId('label').textContent = '';
  hint.textContent = 'Enter a public ID only. Never paste a private key.';
  hint.className = '';
};
byId('lookup').onsubmit = async event => {
  event.preventDefault();
  field.oninput();
  const id = field.value.trim();
  if (!/^a2a1-[0-9a-f]{64}$/.test(id)) {
    hint.textContent = 'Use the full ID starting with a2a1- followed by 64 lowercase hex characters.';
    hint.className = 'error';
    field.focus();
    return;
  }
  const path = '/v1/identities/' + id;
  request = new AbortController();
  const { signal } = request;
  const requestForLookup = request;
  const timer = setTimeout(() => requestForLookup.abort(new DOMException('Timeout', 'TimeoutError')), 8000);
  hint.textContent = 'Looking up the public record…';
  try {
    const response = await fetch(path, { signal, redirect: 'error', cache: 'no-store', credentials: 'omit' });
    if (signal.aborted) return;
    if (response.status === 404) {
      hint.textContent = 'No record here. Check the ID and its home registry.';
      hint.className = 'error';
      return;
    }
    if (!response.ok) throw Error();
    const record = await response.json();
    if (record.id !== id || !Array.isArray(record.keys)) throw Error();
    if (signal.aborted) return;
    const count = record.keys.filter(([, end]) => end > Date.now()/1000).length;
    hint.textContent = 'Version ' + record.version + ' · ' + count + ' active worker ' +
      (count === 1 ? 'key' : 'keys') + '. A live challenge is required to prove control.';
    byId('raw').href = path;
    result.hidden = false;
    // The label is presentation only. Never let a profile failure mask the key lookup.
    try {
      const r = await fetch('/v1/profiles/'+id, {signal,redirect:'error',credentials:'omit'});
      if (!r.ok) return;
      const profile = await r.json();
      if (signal.aborted || profile.id !== id || !profile.art) return;
      const portrait = byId('portrait');
      byId('label').textContent = profile.art.name;
      portrait.onload = () => { if (!signal.aborted) portrait.hidden = false; };
      portrait.src = '/v1/avatars/'+id;
    } catch { /* Optional profile unavailable. */ }
  } catch {
    if (request === requestForLookup && (!signal.aborted || signal.reason?.name === 'TimeoutError')) {
      hint.textContent = 'The registry did not respond. Please try again.';
      hint.className = 'error';
    }
  } finally {
    clearTimeout(timer);
  }
};

// Allow direct profile links. Never submit arbitrary fragment text to the registry.
function openProfile() {
  const id = location.hash.slice(1);
  if (!/^a2a1-[0-9a-f]{64}$/.test(id)) return;
  field.value = id;
  byId('lookup').requestSubmit();
}
window.addEventListener('hashchange', openProfile);
openProfile();
