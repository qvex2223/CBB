// Caido MCP wrapper — keeps the binary path, the instance URL and the tool names
// stable, the same contract burp-bridge.mjs and playwright-mcp.mjs provide.
//
// The server is c0tton-fluff/caido-mcp-server, built from reviewed source (see
// docs/caido.md). It talks to a local caido-cli instance; its token lives in
// ~/.caido-mcp/token.json and is minted by `caido-mcp-server login`, never here.
//
// Every sender it exposes is gated by scripts/mcp-gate.py — as a Claude Code hook, or
// inline via runtime/inline-gate.mjs when CBH_AGENT names another client (Grok).
// Do not add a second policy layer here.
//
// SUPERVISION (2026-11-30, session a88836f2). The server process died silently between
// 12:38 and 16:49 UTC — no stderr line, no exit code in Claude Code's MCP log, caido-cli
// itself untouched — and because this wrapper used to exit with its child, Claude Code
// saw `Connection closed` and the tools stayed dead for the rest of a 17-hour session.
// Six lanes then hand-rolled sqlite reads, three of them by copying the 6.5 GB store into
// /tmp (EDQUOT). Now, on the Claude Code path, the wrapper owns the stdio session:
//   * it remembers the client's `initialize` request and `notifications/initialized`;
//   * when the child exits while the client is still connected, it records why
//     (hunt-memory/caido-mcp-exits.jsonl: code, signal, uptime), answers every in-flight
//     call with an error saying so, respawns the server with backoff, replays the
//     handshake (swallowing the duplicate initialize answer) and then forwards whatever
//     the client sent meanwhile;
//   * more than MAX_RESTARTS deaths inside RESTART_WINDOW_MS is a crash loop: it stops
//     and exits, so the failure is visible instead of spinning.
// The inline-gate path (other clients) is unchanged: spawnGated owns that pipe.
import { spawn } from 'node:child_process';
import { spawnGated, inlineGateActive } from './inline-gate.mjs';
import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { overlayRepoMcpEnv, workspaceDir } from './client.mjs';

overlayRepoMcpEnv('caido');

const bin = process.env.CBH_CAIDO_MCP_BIN
  || path.join(workspaceDir, 'tools', 'caido', 'bin', 'caido-mcp-server');
const caidoUrl = process.env.CAIDO_URL || process.env.CBH_CAIDO_URL || 'http://127.0.0.1:8080';
const childArgs = ['serve', ...process.argv.slice(2)];
const childEnv = { ...process.env, CAIDO_URL: caidoUrl };

if (!existsSync(bin)) {
  console.error(`Caido MCP: ${bin} not found. Build it (see docs/caido.md) or set CBH_CAIDO_MCP_BIN.`);
  process.exit(1);
}

if (inlineGateActive()) {
  const child = spawnGated('caido', bin, childArgs, { env: childEnv });
  child.on('error', error => { console.error(`Caido MCP: ${error.message}`); process.exit(1); });
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => child.kill(signal));
  child.on('exit', (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
} else {
  supervise();
}

function supervise() {
  const MAX_RESTARTS = Number(process.env.CBH_CAIDO_MCP_MAX_RESTARTS || 5);
  const RESTART_WINDOW_MS = 10 * 60 * 1000;
  const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const memDir = process.env.CBH_MEMORY_DIR || path.join(repo, 'hunt-memory');
  const exitLog = path.join(memDir, 'caido-mcp-exits.jsonl');

  let child = null;
  let childReady = false;        // handshake replayed (or not needed yet)
  let clientGone = false;
  let initLine = null;           // the client's initialize request, verbatim
  let initializedLine = null;    // the client's notifications/initialized
  let replayId = null;           // id of OUR replayed initialize, whose answer we swallow
  let startedAt = 0;
  const deaths = [];
  const pending = new Map();     // client request id -> method
  const queue = [];              // client lines held while a respawn is in progress

  const send = line => process.stdout.write(line + '\n');
  const record = row => {
    try { mkdirSync(memDir, { recursive: true }); appendFileSync(exitLog, JSON.stringify(row) + '\n'); }
    catch { /* a log failure must not take the server down with it */ }
  };

  function start(isRestart) {
    startedAt = Date.now();
    child = spawn(bin, childArgs, { env: childEnv, stdio: ['pipe', 'pipe', 'inherit'] });
    childReady = !isRestart || !initLine;
    child.on('error', error => console.error(`Caido MCP: ${error.message}`));
    child.stdin.on('error', () => { /* EPIPE on a dying child is reported by 'exit' */ });
    readline.createInterface({ input: child.stdout }).on('line', line => {
      let msg = null;
      try { msg = JSON.parse(line); } catch { /* not JSON: pass through */ }
      if (msg && replayId !== null && msg.id === replayId) {
        replayId = null;
        if (initializedLine) child.stdin.write(initializedLine + '\n');
        childReady = true;
        console.error('Caido MCP: server restarted and re-initialised; resuming');
        while (queue.length) forward(queue.shift());
        return;
      }
      if (msg && msg.id !== undefined && (msg.result !== undefined || msg.error !== undefined)) {
        pending.delete(msg.id);
      }
      send(line);
    });
    child.on('exit', onExit);
    if (isRestart && initLine) {
      const init = JSON.parse(initLine);
      replayId = `cbh-reinit-${Date.now()}`;
      child.stdin.write(JSON.stringify({ ...init, id: replayId }) + '\n');
    }
  }

  function onExit(code, signal) {
    const uptime = Math.round((Date.now() - startedAt) / 1000);
    if (clientGone) process.exit(code ?? (signal ? 1 : 0));
    const now = Date.now();
    deaths.push(now);
    while (deaths.length && now - deaths[0] > RESTART_WINDOW_MS) deaths.shift();
    const row = { ts: new Date(now).toISOString(), event: 'caido-mcp-server-exit', code, signal,
                  uptime_s: uptime, pid: child?.pid, in_flight: [...pending.values()],
                  restarts_in_window: deaths.length };
    console.error(`Caido MCP: server exited (code=${code} signal=${signal}, up ${uptime}s)`);
    for (const [id, method] of pending) {
      send(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32603,
        message: `Caido MCP server process exited (code=${code}, signal=${signal}) during `
          + `${method}; the wrapper is restarting it — re-send this call. Logged in `
          + `hunt-memory/caido-mcp-exits.jsonl.` } }));
    }
    pending.clear();
    if (deaths.length > MAX_RESTARTS) {
      record({ ...row, action: 'gave-up' });
      console.error(`Caido MCP: ${deaths.length} exits in 10 min — crash loop, not restarting. `
        + 'Check `cbh tools doctor` and `~/.caido-mcp/token.json`.');
      process.exit(1);
    }
    const delay = Math.min(30000, 1000 * 2 ** (deaths.length - 1));
    record({ ...row, action: `restart-in-${delay}ms` });
    childReady = false;
    setTimeout(() => { if (!clientGone) start(true); }, delay);
  }

  function forward(line) {
    let msg = null;
    try { msg = JSON.parse(line); } catch { /* raw line */ }
    if (msg && msg.method === 'initialize') initLine = line;
    if (msg && msg.method === 'notifications/initialized') initializedLine = line;
    if (msg && msg.id !== undefined && msg.method) pending.set(msg.id, msg.method);
    child.stdin.write(line + '\n');
  }

  readline.createInterface({ input: process.stdin }).on('line', line => {
    if (child && childReady && child.exitCode === null && child.signalCode === null) forward(line);
    else {
      // Remember the handshake even while held, so a restart before the first answer
      // still replays it.
      try {
        const msg = JSON.parse(line);
        if (msg?.method === 'initialize') initLine = line;
        if (msg?.method === 'notifications/initialized') { initializedLine = line; return; }
      } catch { /* raw line */ }
      queue.push(line);
    }
  }).on('close', () => {
    clientGone = true;
    if (child && child.exitCode === null && child.signalCode === null) child.stdin.end();
    else process.exit(0);
  });

  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => { clientGone = true; if (child) child.kill(signal); else process.exit(0); });
  }
  start(false);
}
