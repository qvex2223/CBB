import { spawn } from 'node:child_process';
import readline from 'node:readline';
const [wrapper, bin, mem] = process.argv.slice(2);
const p = spawn(process.execPath, [wrapper], { env: { ...process.env, CBH_CAIDO_MCP_BIN: bin, CBH_MEMORY_DIR: mem, CBH_AGENT: 'claude', CLAUDECODE: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
const got = [];
readline.createInterface({ input: p.stdout }).on('line', l => { got.push(JSON.parse(l)); console.log('<-', l); });
const w = o => p.stdin.write(JSON.stringify(o) + '\n');
const sleep = ms => new Promise(r => setTimeout(r, ms));
w({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
await sleep(300); w({ jsonrpc: '2.0', method: 'notifications/initialized' });
w({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'x' } }); await sleep(300);
w({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'die' } }); await sleep(100);
w({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'x' } });   // arrives during restart
await sleep(2000);
w({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'x' } }); await sleep(400);
p.stdin.end(); await sleep(400);
const by = id => got.find(g => g.id === id);
const ok = by(1)?.result && by(2)?.result && by(3)?.error && /re-send/.test(by(3).error.message)
  && /ok from/.test(by(4)?.result?.content?.[0]?.text) && /ok from/.test(by(5)?.result?.content?.[0]?.text)
  && by(2).result.content[0].text !== by(5).result.content[0].text
  && !got.some(g => String(g.id).startsWith('cbh-reinit'));
console.log(ok ? 'PASS' : 'FAIL', 'exit', p.exitCode);
process.exit(ok ? 0 : 1);
