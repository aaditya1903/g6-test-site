/* G6 study test site. Everything stays in this browser: no server, no analytics.
   Passwords are never stored. Only a salted PBKDF2 hash is kept, so a wrong password really fails. */
const K = 'g6study.';
const $ = id => document.getElementById(id);
const read = (k, d) => { try { return JSON.parse(localStorage.getItem(K + k)) ?? d; } catch { return d; } };
const write = (k, v) => localStorage.setItem(K + k, JSON.stringify(v));
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');

/* Shared family login for T4. Works on every device without signing up. */
const BUILT_IN = { 'family.demo': { salt: 'g6-family', hash: '01520c9879e4813f4f132e91fe436f4d932a929ef58e434c1d0c94162a055d5e' } };

async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', iterations: 120000, salt: new TextEncoder().encode(salt) }, key, 256));
}
const norm = u => u.trim().toLowerCase();
const users = () => ({ ...read('users', {}), ...BUILT_IN });
function log(event, user, how) {
  const l = read('log', []);
  l.push({ t: new Date().toISOString(), event, user, how: how || '' });
  write('log', l);
}
/* How did the password get into the box? Useful for telling autofill from manual entry. */
function watch(input) {
  /* Count single characters added by a real person. Works with phone keyboards, which often send no key names. */
  let typed = 0, pasted = false, last = input.value.length;
  input.addEventListener('input', e => {
    const n = input.value.length;
    if (n === 0) { typed = 0; pasted = false; }
    else if (e.isTrusted && n === 1) { typed = 1; pasted = false; }   /* started again over the old text */
    else if (e.isTrusted && n - last === 1) typed++;
    last = n;
  });
  input.addEventListener('paste', () => { pasted = true; });
  return () => pasted ? 'pasted' : input.value && typed >= input.value.length ? 'typed' : 'filled';
}
function say(text, ok) { const m = $('msg'); m.textContent = text; m.className = 'msg ' + (ok ? 'ok' : 'err'); }
function goodPw(a, b) {
  if (a.length < 8) { say('Use at least 8 characters.'); return false; }
  if (a !== b) { say('The two passwords do not match.'); return false; }
  return true;
}
const session = () => read('session', null);

const pages = {
  signup() {
    const how = watch($('password'));
    $('form').addEventListener('submit', async e => {
      e.preventDefault();
      const u = norm($('username').value), p = $('password').value;
      if (!goodPw(p, $('confirm').value)) return;
      if (users()[u]) return say('That username is already taken on this device.');
      const all = read('users', {}), salt = hex(crypto.getRandomValues(new Uint8Array(8)));
      all[u] = { salt, hash: await hashPw(p, salt) }; write('users', all);
      write('session', u); log('account created', u, how()); location.href = 'account.html?new=1';
    });
  },
  login() {
    if (new URLSearchParams(location.search).has('out')) say('You have signed out.', true);
    if (new URLSearchParams(location.search).has('linked')) say('This device is ready. Please sign in.', true);
    const how = watch($('password'));
    $('form').addEventListener('submit', async e => {
      e.preventDefault();
      const u = norm($('username').value), rec = users()[u];
      if (rec && await hashPw($('password').value, rec.salt) === rec.hash) {
        write('session', u); log('sign-in succeeded', u, how()); location.href = 'account.html';
      } else { log('sign-in failed', u, how()); say('That username or password is not correct.'); }
    });
  },
  account() {
    const u = session(); if (!u) return location.replace('login.html');
    $('who').textContent = u;
    const q = new URLSearchParams(location.search);
    if (q.has('new')) say('Account created. You are signed in.', true);
    if (q.has('changed')) say('Password changed.', true);
    if (BUILT_IN[u]) { $('phone').remove(); $('change').remove(); }
    else {
      const r = read('users', {})[u];
      const link = new URL('link.html', location.href).href + '#' + encodeURIComponent(btoa(JSON.stringify([u, r.salt, r.hash])));
      const code = qrcode(0, 'L'); code.addData(link); code.make(); $('qr').innerHTML = code.createSvgTag({ scalable: true, margin: 4 });
    }
    $('out').addEventListener('click', () => { log('signed out', u); localStorage.removeItem(K + 'session'); location.href = 'login.html?out=1'; });
  },
  change() {
    const u = session(); if (!u || BUILT_IN[u]) return location.replace('login.html');
    $('username').value = u;
    const how = watch($('password'));
    $('form').addEventListener('submit', async e => {
      e.preventDefault();
      const all = read('users', {}), r = all[u], p = $('password').value;
      if (await hashPw($('current').value, r.salt) !== r.hash) { log('password change failed', u); return say('Your current password is not correct.'); }
      if (!goodPw(p, $('confirm').value)) return;
      if (p === $('current').value) return say('Choose a password that is different from the current one.');
      const salt = hex(crypto.getRandomValues(new Uint8Array(8)));
      all[u] = { salt, hash: await hashPw(p, salt) }; write('users', all);
      log('password changed', u, how()); location.href = 'account.html?changed=1';
    });
  },
  link() {
    try {
      const [u, salt, hash] = JSON.parse(atob(decodeURIComponent(location.hash.slice(1))));
      if (![u, salt, hash].every(x => typeof x === 'string') || !/^[0-9a-f]{64}$/.test(hash)) throw 0;
      const all = read('users', {}); all[u] = { salt, hash }; write('users', all);
      localStorage.removeItem(K + 'session'); log('device linked', u); location.replace('login.html?linked=1');
    } catch { say('This link did not work. Scan the code on the laptop again.'); }
  },
  facilitator() {
    const l = read('log', []);
    for (const r of l) {
      const tr = $('rows').insertRow();
      for (const v of [new Date(r.t).toLocaleString('en-GB'), r.event, r.user, r.how]) tr.insertCell().textContent = v;
    }
    if (!l.length) $('rows').insertRow().insertCell().textContent = 'Nothing yet on this device.';
    $('save').addEventListener('click', () => {
      const csv = 'time,event,username,password_entry\n' + l.map(r => [r.t, r.event, r.user, r.how].map(v => '"' + String(v).replace(/"/g, '""') + '"').join(',')).join('\n');
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); a.download = 'test-site-events.csv'; a.click();
    });
    $('reset').addEventListener('click', () => {
      if ($('reset').dataset.sure) { Object.keys(localStorage).filter(k => k.startsWith(K)).forEach(k => localStorage.removeItem(k)); location.reload(); }
      else { $('reset').dataset.sure = 1; $('reset').textContent = 'Press again to clear this device'; }
    });
  }
};
const run = pages[document.body.dataset.page]; if (run) run();
