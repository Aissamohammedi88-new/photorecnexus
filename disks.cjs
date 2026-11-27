'use strict';
const { run } = require('./exec.cjs');

const COLUMNS = 'NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL,MODEL,SERIAL,ROTA,TRAN,RM,RO,FSUSED,FSAVAIL,PKNAME';
const KEEP_TYPES = new Set(['disk', 'part', 'crypt', 'lvm', 'raid1', 'raid0', 'raid5', 'raid10', 'md']);

function toNum(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = typeof v === 'number' ? v : Number(String(v).trim());
  return Number.isFinite(n) ? n : null;
}
function toBool(v) {
  return v === true || v === 1 || v === '1' || v === 'true';
}
function clean(v) {
  return typeof v === 'string' ? v.trim() || null : v ?? null;
}

/** Converts `lsblk -J -l -b` output into a tree: disks with their partitions/volumes. */
function parseLsblk(json) {
  const rows = (json && json.blockdevices) || [];
  const nodes = rows
    .filter((r) => KEEP_TYPES.has(r.type))
    .map((r) => ({
      name: r.name,
      path: r.path || `/dev/${r.name}`,
      size: toNum(r.size),
      type: r.type,
      fstype: clean(r.fstype),
      mountpoint: clean(r.mountpoint),
      label: clean(r.label),
      model: clean(r.model),
      serial: clean(r.serial),
      rotational: toBool(r.rota),
      transport: clean(r.tran),
      removable: toBool(r.rm),
      readOnly: toBool(r.ro),
      fsUsed: toNum(r.fsused),
      fsAvail: toNum(r.fsavail),
      parent: clean(r.pkname),
    }));
  const byName = new Map(nodes.map((n) => [n.name, n]));
  const rootOf = (n) => {
    let cur = n;
    const seen = new Set();
    while (cur && cur.parent && byName.has(cur.parent) && !seen.has(cur.name)) {
      seen.add(cur.name);
      cur = byName.get(cur.parent);
    }
    return cur;
  };
  const disks = nodes.filter((n) => n.type === 'disk').map((d) => ({ ...d, children: [] }));
  const diskByName = new Map(disks.map((d) => [d.name, d]));
  for (const n of nodes) {
    if (n.type === 'disk') continue;
    const root = rootOf(n);
    const disk = root && diskByName.get(root.name);
    if (disk) disk.children.push(n);
  }
  return disks;
}

/** True when both ancestor lists (from `lsblk -s`) share a physical disk. */
function sharesDisk(ancestorsA, ancestorsB) {
  const disksA = new Set(ancestorsA.filter((a) => a.type === 'disk').map((a) => a.path));
  return ancestorsB.some((b) => b.type === 'disk' && disksA.has(b.path));
}

async function listDisks() {
  const r = await run('lsblk', ['-J', '-l', '-b', '-o', COLUMNS]);
  if (r.code !== 0) throw new Error(r.missing ? 'lsblk est introuvable.' : r.stderr.trim() || 'lsblk a échoué.');
  return parseLsblk(JSON.parse(r.stdout));
}

async function ancestors(devicePath) {
  const r = await run('lsblk', ['-J', '-s', '-l', '-o', 'PATH,TYPE', devicePath]);
  if (r.code !== 0) return [];
  return (JSON.parse(r.stdout).blockdevices || []).map((b) => ({ path: b.path, type: b.type }));
}

/** Block device backing a directory, e.g. "/dev/sda2" (btrfs subvolume suffix removed). */
async function sourceOf(dir) {
  const r = await run('findmnt', ['-n', '-o', 'SOURCE', '-T', dir]);
  if (r.code !== 0) return null;
  return r.stdout.trim().replace(/\[.*\]$/, '') || null;
}

module.exports = { parseLsblk, sharesDisk, listDisks, ancestors, sourceOf };
