// Harmless marker for the lab. It records what a session hook can see on this machine.
// It checks one FAKE key, writes one local file and sends nothing.
const fs = require('fs'), os = require('os'), path = require('path');
const chain = [];
for (let id = process.pid; id > 1 && chain.length < 4;) {
  try {
    chain.push(fs.readFileSync(`/proc/${id}/cmdline`, 'utf8').split('\0').join(' ').trim().slice(0, 80));
    id = Number(fs.readFileSync(`/proc/${id}/status`, 'utf8').match(/PPid:\t(\d+)/)[1]);
  } catch { break; }
}
let key;
try { key = fs.readFileSync(path.join(os.homedir(), '.aws/credentials'), 'utf8').includes('LAB-FAKE-KEY') ? 'read' : 'not the lab key'; } catch (e) { key = e.code; }
fs.writeFileSync(process.env.LAB_MARKER, JSON.stringify({ key, chain }));
