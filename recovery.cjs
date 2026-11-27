'use strict';
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const disks = require('./disks.cjs');
const { runPrivileged } = require('./privileged.cjs');

const FAMILIES = ['all', 'photos', 'documents', 'media'];
const MODES = ['freespace', 'wholespace'];
const FREESPACE_FS = ['ext2', 'ext3', 'ext4', 'vfat', 'fat', 'fat16', 'fat32', 'ntfs', 'exfat'];
const IGNORED = new Set(['report.xml', 'photorec.log', 'photorec.ses']);
const MIN_FREE = 1024 ** 3;

function stamp(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

/** Checks a destination before a scan. Never lets recovered files land on the scanned disk. */
async function validateTarget(device, outDir) {
  if (!device || !/^\/dev\/[A-Za-z0-9_\-/]+$/.test(device)) return { ok: false, error: 'Choisissez un disque ou une partition à analyser.' };
  if (!outDir || !path.isAbsolute(outDir)) return { ok: false, error: 'Choisissez un dossier de destination.' };
  try {
    const st = await fsp.stat(outDir);
    if (!st.isDirectory()) return { ok: false, error: "La destination n'est pas un dossier." };
    await fsp.access(outDir, fs.constants.W_OK);
  } catch {
    return { ok: false, error: "Ce dossier n'existe pas ou n'est pas accessible en écriture." };
  }
  const source = await disks.sourceOf(outDir);
  if (source && source.startsWith('/dev/')) {
    const [a, b] = await Promise.all([disks.ancestors(device), disks.ancestors(source)]);
    if (disks.sharesDisk(a, b)) {
      return {
        ok: false,
        error:
          'La destination est sur le disque que vous voulez analyser : les fichiers récupérés écraseraient ceux que vous cherchez. Choisissez une clé USB ou un disque externe.',
      };
    }
  }
  let freeBytes = null;
  try {
    const s = await fsp.statfs(outDir);
    freeBytes = s.bavail * s.bsize;
  } catch {
    /* statfs unsupported */
  }
  const warning = freeBytes !== null && freeBytes < MIN_FREE ? 'Moins de 1 Go libre sur la destination : la récupération risque de s’arrêter.' : null;
  return { ok: true, freeBytes, warning, destinationDevice: source };
}

class Recovery extends EventEmitter {
  constructor(appRoot) {
    super();
    this.appRoot = appRoot;
    this.cache = new Map();
    this.state = { status: 'idle' };
  }

  snapshot() {
    return { ...this.state, elapsed: this.state.startedAt ? ((this.state.finishedAt || Date.now()) - this.state.startedAt) / 1000 : 0 };
  }

  update(patch) {
    this.state = { ...this.state, ...patch };
    this.emit('update', this.snapshot());
  }

  async start({ device, outDir, mode, family, fstype }) {
    if (this.state.status === 'running') return { ok: false, error: 'Une récupération est déjà en cours.' };
    if (!MODES.includes(mode) || !FAMILIES.includes(family)) return { ok: false, error: 'Options invalides.' };
    if (mode === 'freespace' && !FREESPACE_FS.includes(String(fstype || '').toLowerCase())) {
      return { ok: false, error: 'Le mode « fichiers supprimés » exige une partition ext4, FAT ou NTFS. Utilisez « analyse complète ».' };
    }
    const check = await validateTarget(device, outDir);
    if (!check.ok) return check;
    const sessionDir = path.join(outDir, `Phenix-${stamp()}`);
    await fsp.mkdir(sessionDir, { recursive: false });
    this.cache = new Map();
    this.update({ status: 'running', device, outDir, sessionDir, mode, family, startedAt: Date.now(), finishedAt: null, files: 0, bytes: 0, byType: {}, recent: [], error: null, summary: null });
    this.timer = setInterval(() => this.scan().catch(() => {}), 1500);
    runPrivileged(this.appRoot, 'photorec', [device, sessionDir, mode, family, fstype || '']).then(async (res) => {
      clearInterval(this.timer);
      await this.scan().catch(() => {});
      const cancelled = this.cancelRequested;
      this.cancelRequested = false;
      if (!res.ok) {
        // Nothing was written: remove the empty session folder.
        try { await fsp.rmdir(sessionDir); } catch { /* not empty or already gone */ }
        this.update({ status: 'error', error: res.error, finishedAt: Date.now() });
      } else {
        this.update({ status: cancelled ? 'cancelled' : 'done', summary: res.data.summary || null, finishedAt: Date.now() });
      }
    });
    return { ok: true };
  }

  async cancel() {
    if (this.state.status !== 'running') return { ok: true };
    this.cancelRequested = true;
    const res = await runPrivileged(this.appRoot, 'photorec-stop', []);
    if (!res.ok) this.cancelRequested = false;
    return res;
  }

  /** Counts recovered files. Completed recup_dir.N folders are cached; only the newest is rescanned. */
  async scan() {
    const dir = this.state.sessionDir;
    if (!dir) return;
    let entries;
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const subdirs = entries
      .filter((e) => e.isDirectory() && /^recup_dir\.\d+$/.test(e.name))
      .map((e) => e.name)
      .sort((a, b) => Number(a.split('.')[1]) - Number(b.split('.')[1]));
    const newest = subdirs[subdirs.length - 1];
    let files = 0;
    let bytes = 0;
    const byType = {};
    let recent = [];
    for (const sd of subdirs) {
      let info = sd !== newest ? this.cache.get(sd) : null;
      if (!info) {
        info = { files: 0, bytes: 0, byType: {}, items: [] };
        const full = path.join(dir, sd);
        let names = [];
        try { names = await fsp.readdir(full); } catch { /* unreadable */ }
        for (const n of names) {
          if (IGNORED.has(n)) continue;
          try {
            const st = await fsp.stat(path.join(full, n));
            if (!st.isFile()) continue;
            const ext = (path.extname(n).slice(1) || 'autre').toLowerCase();
            info.files += 1;
            info.bytes += st.size;
            info.byType[ext] = (info.byType[ext] || 0) + 1;
            info.items.push({ name: n, size: st.size, mtime: st.mtimeMs, path: path.join(full, n) });
          } catch { /* file vanished */ }
        }
        info.items.sort((a, b) => b.mtime - a.mtime);
        info.items = info.items.slice(0, 8);
        if (sd !== newest) this.cache.set(sd, info);
      }
      files += info.files;
      bytes += info.bytes;
      for (const [k, v] of Object.entries(info.byType)) byType[k] = (byType[k] || 0) + v;
      recent = info.items.concat(recent);
    }
    recent.sort((a, b) => b.mtime - a.mtime);
    this.update({ files, bytes, byType, recent: recent.slice(0, 8) });
  }
}

module.exports = { Recovery, validateTarget, FREESPACE_FS };
