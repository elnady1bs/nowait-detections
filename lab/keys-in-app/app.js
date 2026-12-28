// The application of the lab. It answers customers with the help of an AI service, and it needs a key for that. Everything is on 127.0.0.1.
// The page /hole runs the text that it gets. It stands for any hole that lets a stranger run code. Never put such a page into a real program.
const http = require('http'), fs = require('fs');
const mode = process.argv[2], api = process.argv[3]; let key;
if (mode === 'file') key = fs.readFileSync(process.argv[4], 'utf8').trim(); else if (mode !== 'broker') key = process.env.AI_KEY;
if (mode === 'clean') delete process.env.AI_KEY; // many guides say: read it once, then delete it
const ask = () => new Promise((ok) => { const q = http.request(mode === 'broker' ? process.argv[4] : api, { headers: mode === 'broker' ? {} : { authorization: `Bearer ${key}` } }, (r) => { let t = ''; r.on('data', (d) => (t += d)); r.on('end', () => ok(t)); }); q.on('error', (e) => ok(e.code)); q.end(); });
http.createServer((q, r) => {
  if (q.url === '/customer') return ask().then((t) => r.end(t));
  if (q.url === '/hole') { let c = ''; q.on('data', (d) => (c += d)); q.on('end', async () => { try { r.end(String(await eval(c))); } catch (e) { r.end(`error ${e.code || e.message}`); } }); return; }
  r.end('hello');
}).listen(0, '127.0.0.1', function () { console.log(this.address().port); });
