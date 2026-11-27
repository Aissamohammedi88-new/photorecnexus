'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { run, which } = require('./exec.cjs');

const INSTALLED_HELPER = '/usr/libexec/phenix/phenix-helper';

function helperCommand(appRoot) {
  if (process.env.PHENIX_HELPER) return [process.env.PHENIX_HELPER];
  if (fs.existsSync(INSTALLED_HELPER)) return [INSTALLED_HELPER];
  const python = which('python3') || '/usr/bin/python3';
  return [python, path.join(appRoot, 'desktop', 'helper', 'phenix-helper')];
}

function explainPkexec(code) {
  if (code === 126) return 'Authentification annulée.';
  if (code === 127) return "Autorisation refusée ou aucun agent d'authentification n'est actif.";
  return null;
}

/** Runs one whitelisted helper action through pkexec. Resolves {ok, data?, error?}. */
async function runPrivileged(appRoot, action, args = [], { onLog, timeout = 0 } = {}) {
  const pkexec = which('pkexec');
  if (!pkexec) return { ok: false, error: "pkexec n'est pas installé (paquet pkexec ou policykit-1)." };
  let result = null;
  const promise = run(pkexec, [...helperCommand(appRoot), action, ...args], {
    timeout,
    onStdoutLine: (line) => {
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return;
      }
      if (msg.type === 'log' && onLog) onLog(msg.text);
      if (msg.type === 'result') result = msg;
    },
  });
  const r = await promise;
  if (result) return result.ok ? { ok: true, data: result.data } : { ok: false, error: result.error };
  return { ok: false, error: explainPkexec(r.code) || r.stderr.trim() || `Échec (code ${r.code}).` };
}

module.exports = { runPrivileged, helperCommand };
