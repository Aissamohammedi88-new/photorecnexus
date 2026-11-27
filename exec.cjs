'use strict';
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const EXTRA_PATHS = ['/usr/sbin', '/sbin', '/usr/local/sbin', '/usr/bin', '/bin'];

function which(name) {
  const dirs = (process.env.PATH || '').split(':').concat(EXTRA_PATHS);
  for (const d of dirs) {
    if (!d) continue;
    const p = path.join(d, name);
    try {
      fs.accessSync(p, fs.constants.X_OK);
      if (fs.statSync(p).isFile()) return p;
    } catch {
      /* not here */
    }
  }
  return null;
}

/** Runs a program without a shell. Resolves {code, stdout, stderr, missing}. */
function run(cmd, args, { timeout = 60000, onStdoutLine, env } = {}) {
  return new Promise((resolve) => {
    const bin = cmd.startsWith('/') ? cmd : which(cmd);
    if (!bin) return resolve({ code: -1, stdout: '', stderr: `${cmd} introuvable`, missing: true });
    const child = spawn(bin, args, { env: env || process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let pending = '';
    const timer = timeout ? setTimeout(() => child.kill('SIGTERM'), timeout) : null;
    child.stdout.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stdout += text;
      if (onStdoutLine) {
        pending += text;
        const lines = pending.split('\n');
        pending = lines.pop() || '';
        for (const l of lines) if (l.trim()) onStdoutLine(l);
      }
    });
    child.stderr.on('data', (c) => (stderr += c.toString('utf8')));
    child.on('error', (e) => {
      if (timer) clearTimeout(timer);
      resolve({ code: -1, stdout, stderr: String(e.message || e), missing: false });
    });
    child.on('close', (code) => {
      if (timer) clearTimeout(timer);
      if (onStdoutLine && pending.trim()) onStdoutLine(pending);
      resolve({ code: code ?? -1, stdout, stderr, missing: false });
    });
  });
}

module.exports = { run, which };
