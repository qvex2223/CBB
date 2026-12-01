#!/usr/bin/env node
import readline from 'node:readline';
const out = o => process.stdout.write(JSON.stringify(o) + '\n');
let inited = false;
readline.createInterface({ input: process.stdin }).on('line', l => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') { inited = true; return out({ jsonrpc: '2.0', id: m.id, result: { serverInfo: { name: 'fake', pid: process.pid } } }); }
  if (m.method === 'notifications/initialized') return;
  if (m.method === 'tools/call') {
    if (!inited) return out({ jsonrpc: '2.0', id: m.id, error: { code: -1, message: 'not initialised' } });
    if (m.params.name === 'die') process.kill(process.pid, 'SIGKILL');
    return out({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `ok from ${process.pid}` }] } });
  }
});
