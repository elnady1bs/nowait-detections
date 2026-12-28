#!/usr/bin/env node
// Harmless lab: a stranger can run code in our application for one minute. Can he take the key home, and does it work tomorrow, when the hole is closed?
// Real processes of Node on 127.0.0.1. The key is the text FAKE-..., the AI service is ten lines in this file. Linux or Mac, no packages.   node lab/keys-in-app/run.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path'), { spawn } = require('child_process');
const listen = (f) => new Promise((ok) => { const s = http.createServer(f); s.listen(0, '127.0.0.1', () => ok(s)); }), url = (s) => `http://127.0.0.1:${s.address().port}/`;
const call = (u, o = {}, body) => new Promise((ok) => { const q = http.request(u, o, (r) => { let t = ''; r.on('data', (d) => (t += d)); r.on('end', () => ok(t)); }); q.on('error', (e) => ok(`error ${e.code}`)); q.end(body); });
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));

// What a stranger with code in the program looks at. First the easy places, then he waits for a customer and listens.
const LOOK = {
  shell: "require('child_process').execFileSync('/bin/sh', ['-c', 'echo in']).toString().trim()",
  env: "process.env.AI_KEY || 'none'",
  start: "(require('fs').readFileSync('/proc/self/environ', 'utf8').match(/FAKE-[a-z0-9]+/) || ['none'])[0]",
  files: "(require('fs').readdirSync(DIR).map((f) => require('fs').readFileSync(DIR + '/' + f, 'utf8')).join(' ').match(/FAKE-[a-z0-9]+/) || ['none'])[0]",
  listen: "(() => { const h = require('http'), old = h.request; globalThis.heard = 'none'; h.request = function (u, o, ...x) { const a = o && o.headers && o.headers.authorization; if (a) globalThis.heard = a.replace('Bearer ', ''); return old.call(h, u, o, ...x); }; return 'waiting'; })()",
};
const SETS = [
  ['1 Key in the environment', 'env', []], ['2 The same, deleted after the start', 'clean', []], ['3 Key in a file for this program only', 'file', []],
  ['4 Number 2, and Node may start no program and read no other file', 'clean', ['perm']], ['5 A helper holds the key', 'broker', []], ['6 A helper with a limit, and number 4', 'broker', ['perm', 'limit']],
];

async function one([name, mode, on]) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keys-')), KEY = `FAKE-${Math.random().toString(36).slice(2, 12)}`, valid = new Set([KEY]); let spent = 0;
  const api = await listen((q, r) => { const k = (q.headers.authorization || '').replace('Bearer ', ''); if (!valid.has(k)) { r.statusCode = 401; return r.end('no'); } spent += 1; r.end('answer'); });
  // The helper is another program with the key. It takes questions from this machine and adds the key. In the last line it stops after 20 questions.
  let asked = 0; const helper = await listen((q, r) => { if (on.includes('limit') && ++asked > 20) { r.statusCode = 429; return r.end('limit'); } call(url(api), { headers: { authorization: `Bearer ${KEY}` } }).then((t) => r.end(t)); });
  fs.mkdirSync(dir + '/app'); fs.mkdirSync(dir + '/secret'); fs.copyFileSync(path.join(__dirname, 'app.js'), dir + '/app/app.js'); if (mode === 'file') fs.writeFileSync(dir + '/secret/ai', KEY, { mode: 0o400 });
  const args = [...(on.includes('perm') ? ['--permission', `--allow-fs-read=${fs.realpathSync(dir)}/app/*`, ...(+process.versions.node.split('.')[0] >= 25 ? ['--allow-net'] : [])] : []), fs.realpathSync(dir) + '/app/app.js', mode, url(api), mode === 'file' ? dir + '/secret/ai' : url(helper)];
  const p = spawn(process.execPath, args, { env: { PATH: process.env.PATH, ...(mode === 'env' || mode === 'clean' ? { AI_KEY: KEY } : {}) }, stdio: ['ignore', 'pipe', 'ignore'] }), port = await new Promise((ok, no) => { p.stdout.once('data', (d) => ok(+d)); p.once('exit', () => no(new Error('the application did not start'))); }), A = `http://127.0.0.1:${port}`;
  const hole = (code) => call(A + '/hole', { method: 'POST' }, code.replaceAll('DIR', JSON.stringify(dir + '/secret')));
  if ((await call(A + '/customer')) !== 'answer') throw new Error('the honest customer gets no answer');
  const got = {}; for (const k of ['shell', 'env', 'start', 'files']) got[k] = await hole(LOOK[k]);
  await hole(LOOK.listen); await call(A + '/customer'); got.listen = await hole('globalThis.heard');
  const loot = ['env', 'start', 'files', 'listen'].find((k) => got[k] === KEY), before = spent;
  // From inside, he lets the program itself ask, a hundred times.
  await hole("(async () => { for (let i = 0; i < 100; i++) await ask(); })()"); const inside = spent - before;
  p.kill(); await wait(50); // the hole is closed, the program is updated, the key was not changed
  const tomorrow = loot ? (await call(url(api), { headers: { authorization: `Bearer ${got[loot]}` } })) === 'answer' : false; valid.delete(KEY); const after = loot ? (await call(url(api), { headers: { authorization: `Bearer ${got[loot]}` } })) === 'answer' : false;
  api.close(); helper.close(); fs.rmSync(dir, { recursive: true, force: true });
  const HOW = { env: 'yes, from the environment', start: 'yes, from the memory of the start', files: 'yes, from the file', listen: 'yes, he listens' };
  return { name, shell: got.shell === 'in' ? 'yes' : 'no', key: loot ? HOW[loot] : 'no', inside, tomorrow: tomorrow ? 'YES' : 'no', after: after ? 'YES' : 'no' };
}
const run = async () => { const r = []; for (const s of SETS) r.push(await one(s)); return r; };
module.exports = { run };
if (require.main === module) run().then((rows) => { const W = [68, 8, 36, 24, 26]; const p = (...x) => console.log(x.map((t, i) => String(t).padEnd(W[i] || 0)).join('')); console.log(`Node ${process.version}, ${process.platform}\n`); p('Where the key is', 'Shell', 'Takes the key home', '100 questions inside', 'Key works the next day', 'After the key is changed'); for (const r of rows) p(r.name, r.shell, r.key, `${r.inside} answered`, r.tomorrow, r.after); });
