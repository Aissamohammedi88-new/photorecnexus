#!/usr/bin/env python3
"""Phénix — diagnostic système (sans privilèges).

Collecte des mesures réelles de la machine et applique des heuristiques
pour produire une liste de problèmes classés par gravité. Sortie : JSON.
"""
import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time

REAL_FS = {"ext2", "ext3", "ext4", "btrfs", "xfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "f2fs", "zfs"}
SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

JOURNAL_PATTERNS = [
    (re.compile(r"I/O error|blk_update_request|Buffer I/O error", re.I), "critical", "storage",
     "Erreurs de lecture/écriture sur un disque",
     "Analysez la santé du disque dans l'onglet Disques et sauvegardez vos données au plus vite."),
    (re.compile(r"EXT4-fs error|BTRFS (error|critical)|XFS.*corruption", re.I), "critical", "storage",
     "Erreurs du système de fichiers",
     "Lancez une vérification (fsck) depuis une clé USB live, puis créez un point de restauration."),
    (re.compile(r"ata\d+.*(failed command|exception|hard resetting)|nvme.*(timeout|reset)", re.I), "warning", "storage",
     "Le contrôleur de disque se réinitialise",
     "Vérifiez le câble/le port SATA et l'état SMART du disque."),
    (re.compile(r"Out of memory|oom-kill|Killed process", re.I), "warning", "memory",
     "Des programmes ont été arrêtés par manque de mémoire",
     "Fermez des applications ou augmentez la taille du swap."),
    (re.compile(r"Machine check|mce:|Hardware Error", re.I), "critical", "hardware",
     "Erreurs matérielles (processeur ou mémoire)",
     "Testez la mémoire avec memtest86+ depuis le menu de démarrage."),
    (re.compile(r"segfault at", re.I), "info", "software",
     "Des programmes ont planté",
     "Mettez à jour le système ; si le même programme plante souvent, réinstallez-le."),
    (re.compile(r"thermal|temperature above threshold|cpu clock throttled", re.I), "warning", "hardware",
     "Surchauffe détectée",
     "Nettoyez les ventilateurs et vérifiez la pâte thermique."),
]


def finding(severity, category, title, detail, fix=""):
    return {"severity": severity, "category": category, "title": title, "detail": detail, "fix": fix}


def run(cmd, timeout=20):
    if not shutil.which(cmd[0]):
        return None
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p
    except (subprocess.TimeoutExpired, OSError):
        return None


# ---------- pure analysers (tested) ----------

def parse_meminfo(text):
    values = {}
    for line in text.splitlines():
        m = re.match(r"^(\w+):\s+(\d+)\s*kB", line)
        if m:
            values[m.group(1)] = int(m.group(2)) * 1024
    return {
        "total": values.get("MemTotal", 0),
        "available": values.get("MemAvailable", 0),
        "swapTotal": values.get("SwapTotal", 0),
        "swapFree": values.get("SwapFree", 0),
    }


def analyse_memory(mem):
    out = []
    if mem["total"]:
        ratio = mem["available"] / mem["total"]
        if ratio < 0.05:
            out.append(finding("critical", "memory", "Mémoire presque saturée",
                               f"Seulement {ratio:.0%} de la mémoire est disponible.",
                               "Fermez les applications gourmandes."))
        elif ratio < 0.15:
            out.append(finding("warning", "memory", "Mémoire faible",
                               f"{ratio:.0%} de la mémoire est disponible.",
                               "Fermez des onglets ou applications inutilisés."))
    if mem["swapTotal"] == 0:
        out.append(finding("info", "memory", "Aucun espace d'échange (swap)",
                           "Sans swap, un pic de mémoire peut figer le système.",
                           "Créez un fichier d'échange de 2 à 4 Go."))
    elif (mem["swapTotal"] - mem["swapFree"]) / mem["swapTotal"] > 0.5:
        out.append(finding("warning", "memory", "Swap très utilisé",
                           "Plus de la moitié du swap est occupée : le système ralentit.",
                           "Ajoutez de la RAM ou réduisez les applications ouvertes."))
    return out


def analyse_usage(mount, percent):
    if percent >= 95:
        return finding("critical", "storage", f"{mount} est plein",
                       f"{percent:.0f} % de l'espace est utilisé.",
                       "Libérez de l'espace : une partition pleine empêche les mises à jour et les sauvegardes.")
    if percent >= 85:
        return finding("warning", "storage", f"{mount} se remplit",
                       f"{percent:.0f} % de l'espace est utilisé.",
                       "Videz la corbeille et le cache apt (sudo apt clean).")
    return None


def analyse_journal(entries):
    """entries : liste de dicts journalctl JSON (MESSAGE, SYSLOG_IDENTIFIER, _COMM)."""
    out, seen = [], {}
    for e in entries:
        msg = e.get("MESSAGE")
        if isinstance(msg, list):  # journalctl encode les messages binaires en tableau d'octets
            msg = bytes(x for x in msg if isinstance(x, int)).decode("utf-8", "replace")
        if not isinstance(msg, str):
            continue
        for rx, sev, cat, title, fix in JOURNAL_PATTERNS:
            if rx.search(msg):
                key = title
                if key not in seen:
                    seen[key] = {"sev": sev, "cat": cat, "fix": fix, "count": 0, "sample": msg[:220]}
                seen[key]["count"] += 1
                break
    for title, s in seen.items():
        out.append(finding(s["sev"], s["cat"], title,
                           f"{s['count']} occurrence(s) depuis le démarrage. Exemple : {s['sample']}", s["fix"]))
    return out


def parse_dpkg_status(text):
    broken = []
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        status, pkg = parts
        if status not in ("ii", "rc", "un", "pn"):
            broken.append({"package": pkg.strip(), "status": status})
    return broken


def compute_score(findings):
    score = 100
    for f in findings:
        score -= {"critical": 25, "warning": 8, "info": 2}.get(f["severity"], 0)
    return max(0, min(100, score))


# ---------- collectors ----------

def collect_system():
    distro = ""
    try:
        with open("/etc/os-release") as f:
            kv = dict(l.strip().split("=", 1) for l in f if "=" in l)
        distro = kv.get("PRETTY_NAME", "").strip('"')
    except OSError:
        pass
    try:
        with open("/proc/uptime") as f:
            uptime = float(f.read().split()[0])
    except OSError:
        uptime = None
    try:
        load = list(os.getloadavg())
    except OSError:
        load = []
    return {"hostname": socket.gethostname(), "kernel": platform.release(), "distro": distro,
            "uptimeSeconds": uptime, "load": load, "cpus": os.cpu_count()}


def collect_mounts():
    rows, seen = [], set()
    try:
        with open("/proc/mounts") as f:
            lines = f.readlines()
    except OSError:
        return rows
    for line in lines:
        dev, mnt, fs = line.split()[:3]
        mnt = mnt.replace("\\040", " ")
        if fs not in REAL_FS or dev in seen:
            continue
        seen.add(dev)
        try:
            st = os.statvfs(mnt)
        except OSError:
            continue
        size = st.f_blocks * st.f_frsize
        if size == 0:
            continue
        avail = st.f_bavail * st.f_frsize
        used = size - st.f_bfree * st.f_frsize
        rows.append({"device": dev, "mount": mnt, "fstype": fs, "size": size, "used": used,
                     "avail": avail, "percent": round(used / (used + avail) * 100, 1) if used + avail else 0})
    return rows


def collect_temperatures():
    temps = []
    for zone in glob.glob("/sys/class/hwmon/hwmon*/temp*_input"):
        try:
            with open(zone) as f:
                value = int(f.read().strip()) / 1000
            base = os.path.dirname(zone)
            with open(os.path.join(base, "name")) as f:
                name = f.read().strip()
            label_path = zone.replace("_input", "_label")
            label = open(label_path).read().strip() if os.path.exists(label_path) else ""
            temps.append({"sensor": name, "label": label, "celsius": value})
        except (OSError, ValueError):
            continue
    return temps


def diagnose():
    findings = []
    system = collect_system()

    try:
        with open("/proc/meminfo") as f:
            memory = parse_meminfo(f.read())
        findings += analyse_memory(memory)
    except OSError:
        memory = None

    mounts = collect_mounts()
    for m in mounts:
        f = analyse_usage(m["mount"], m["percent"])
        if f:
            findings.append(f)

    temps = collect_temperatures()
    hot = [t for t in temps if t["celsius"] >= 85]
    if hot:
        worst = max(hot, key=lambda t: t["celsius"])
        findings.append(finding("critical" if worst["celsius"] >= 95 else "warning", "hardware",
                                "Composant très chaud",
                                f"{worst['sensor']} {worst['label']} : {worst['celsius']:.0f} °C.",
                                "Nettoyez les ventilateurs et vérifiez la ventilation."))

    p = run(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"])
    if p and p.stdout.strip():
        units = [l.split()[0] for l in p.stdout.strip().splitlines() if l.split()]
        findings.append(finding("warning", "software", f"{len(units)} service(s) en échec",
                                ", ".join(units[:8]),
                                "Consultez « journalctl -u <service> » ou redémarrez le service."))

    p = run(["journalctl", "-p", "3", "-b", "--no-pager", "-o", "json", "-n", "2000"], timeout=30)
    journal_access = bool(p and p.returncode == 0)
    if journal_access:
        entries = []
        for line in p.stdout.splitlines():
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
        findings += analyse_journal(entries)

    p = run(["dpkg", "--audit"])
    if p and p.stdout.strip():
        findings.append(finding("critical", "packages", "Paquets endommagés",
                                p.stdout.strip()[:400],
                                "Exécutez « sudo dpkg --configure -a » puis « sudo apt -f install »."))
    p = run(["dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Package}\n"], timeout=30)
    if p and p.returncode == 0:
        broken = parse_dpkg_status(p.stdout)
        if broken:
            findings.append(finding("warning", "packages", f"{len(broken)} paquet(s) à moitié installé(s)",
                                    ", ".join(b["package"] for b in broken[:10]),
                                    "Exécutez « sudo apt -f install »."))

    if os.path.exists("/var/run/reboot-required"):
        findings.append(finding("info", "software", "Redémarrage nécessaire",
                                "Des mises à jour attendent un redémarrage pour être appliquées.",
                                "Redémarrez quand vous le pouvez."))

    if shutil.which("timeshift") is None:
        findings.append(finding("warning", "backup", "Timeshift n'est pas installé",
                                "Sans points de restauration, une mise à jour ratée peut rendre le système inutilisable.",
                                "Installez-le : sudo apt install timeshift"))
    elif not os.path.exists("/etc/timeshift/timeshift.json"):
        findings.append(finding("warning", "backup", "Aucune sauvegarde système configurée",
                                "Timeshift est installé mais n'a jamais été configuré.",
                                "Ouvrez l'onglet Restauration pour créer votre premier point."))

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return {
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "system": system, "memory": memory, "mounts": mounts, "temperatures": temps,
        "journalAccess": journal_access, "findings": findings, "score": compute_score(findings),
    }


if __name__ == "__main__":
    print(json.dumps(diagnose(), ensure_ascii=False))
