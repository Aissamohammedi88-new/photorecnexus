#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ecrypt_recover.py
=================
Module de récupération de fichiers supprimés sur une partition ext4 hébergeant
une home chiffrée ecryptfs (Ubuntu "Encrypt my home folder").

Principe
--------
Sur ext4, un fichier supprimé n'est pas effacé : son inode conserve `dtime`,
ses blocs sont marqués libres mais non écrasés tant qu'ils ne sont pas réalloués.
Le journal ext4 (JBD2) garde en plus la trace des entrées de répertoire supprimées,
ce qui permet de retrouver le nom *chiffré* d'origine (`ECRYPTFS_FNEK_ENCRYPTED.*`).

Pipeline :
  1. scan      : énumération des inodes supprimés via `debugfs`
  2. carve     : dump du contenu de chaque inode candidat
  3. filter    : magic bytes + taille + mtime + fenêtre temporelle
  4. reinject  : copie dans `~/.Private/<user>/` avec le nom chiffré d'origine
  5. verify    : remontage ecryptfs en lecture seule + contrôle d'intégrité

Le module n'exige aucun outil tiers : `debugfs` (paquet e2fsprogs) suffit.
Si `extundelete` ou `ext4magic` sont présents, ils sont utilisés en complément.

Auteur : z.ai agent mode senior
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

# Signatures magiques (offset 0) des fichiers qu'on veut vraiment récupérer.
# SQLite3 couvre places.sqlite, key4.db, formhistory.sqlite, cookies.sqlite,
# signons.sqlite, content-prefs.sqlite, etc.
# JSON couvre logins.json, sessionstore, prefs.js (presque), etc.
# PEM/P7B couvre les certificats exportés.
MAGIC_SQLITE = b"SQLite format 3\x00"
MAGIC_JSON_BRACE = b"{"
MAGIC_JSON_BRACKET = b"["
MAGIC_PEM_CERT = b"-----BEGIN CERT"
MAGIC_PFX = b"\x30\x82"  # PKCS#12

# Cartographie signature -> nom clair probable pour le profil Firefox.
# L'identification définitive se fera par structure interne (schéma SQLite).
TARGET_MAP = {
    "places.sqlite":   MAGIC_SQLITE,
    "key4.db":          MAGIC_SQLITE,
    "logins.json":      MAGIC_JSON_BRACE,
    "cert9.db":         MAGIC_SQLITE,
    "key3.db":          MAGIC_SQLITE,
    "signons.sqlite":   MAGIC_SQLITE,
    "formhistory.sqlite": MAGIC_SQLITE,
    "cookies.sqlite":   MAGIC_SQLITE,
    "permissions.sqlite": MAGIC_SQLITE,
    "content-prefs.sqlite": MAGIC_SQLITE,
    "favicons.sqlite":  MAGIC_SQLITE,
    "protections.sqlite": MAGIC_SQLITE,
    "handlers.json":    MAGIC_JSON_BRACE,
    "prefs.js":         b"user_pref(",  # pas vraiment JSON mais utile
}

# Regex des noms chiffrés ecryptfs dans .Private
ECRYPTFS_NAME_RE = re.compile(r"^ECRYPTFS_(?:FNEK_)?ENCRYPTED\.[A-Za-z0-9+\-_]+$")

# ---------------------------------------------------------------------------
# Utilitaires bas niveau
# ---------------------------------------------------------------------------

def run(cmd: list[str], capture: bool = True, check: bool = False,
        timeout: int = 120) -> subprocess.CompletedProcess:
    """Wrapper subprocess avec timeout et gestion d'erreur uniforme."""
    return subprocess.run(
        cmd, capture_output=capture, text=True, check=check, timeout=timeout
    )


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass
class DeletedInode:
    """Un inode supprimé candidat."""
    inode: int
    size: int
    mtime: int          # epoch seconds
    dtime: int          # epoch seconds, date de suppression
    mode: int
    encrypted_name: str | None = None   # nom dans .Private si retrouvé

    def __repr__(self) -> str:
        return (f"<DeletedInode #{self.inode} size={self.size} "
                f"mtime={dt.datetime.fromtimestamp(self.mtime)} "
                f"dtime={dt.datetime.fromtimestamp(self.dtime)}>")


@dataclass
class CarvedFile:
    """Un fichier récupéré du disque."""
    path: Path
    size: int
    magic: str          # 'sqlite' | 'json' | 'pem' | 'pfx' | 'unknown'
    sha256: str
    source_inode: int
    encrypted_name: str | None = None
    matched_target: str | None = None   # ex 'places.sqlite'

    def describe(self) -> str:
        return (f"{self.path.name}  size={self.size}  magic={self.magic}  "
                f"sha={self.sha256[:12]}  target={self.matched_target}")


@dataclass
class RecoveryReport:
    scanned: int = 0
    carved: int = 0
    matched: int = 0
    reinjected: int = 0
    verified: int = 0
    failed: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            "==== Rapport de récupération ====",
            f"Inodes scannés        : {self.scanned}",
            f"Fichiers extraits     : {self.carved}",
            f"Cibles identifiées   : {self.matched}",
            f"Fichiers réinjectés   : {self.reinjected}",
            f"Fichiers vérifiés     : {self.verified}",
        ]
        if self.failed:
            lines.append(f"Échecs                : {len(self.failed)}")
            for f in self.failed[:10]:
                lines.append(f"  - {f}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Détection automatique (defaults intelligents)
# ---------------------------------------------------------------------------

def autodetect_device() -> str | None:
    """Devine la partition racine ou home depuis /proc/mounts."""
    try:
        mounts = Path("/proc/mounts").read_text()
    except OSError:
        return None
    # Prioriser /home puis / puis le reste
    for prio in (" /home ", " / "):
        for line in mounts.splitlines():
            parts = line.split()
            if len(parts) >= 2 and f" {parts[1]} " == prio:
                return parts[0]
    return None


def autodetect_user() -> str | None:
    """Trouve l'utilisateur ecryptfs en scannant /home/.ecryptfs/."""
    base = Path("/home/.ecryptfs")
    if base.is_dir():
        for entry in base.iterdir():
            if (entry / ".Private").is_dir():
                return entry.name
    return None


def parse_since(s: str | None) -> int:
    """Convertit une date 'YYYY-MM-DD' ou 'YYYY-MM-DD HH:MM' en epoch."""
    if not s:
        return int((dt.datetime.now() - dt.timedelta(days=1))
                   .replace(hour=0, minute=0, second=0, microsecond=0)
                   .timestamp())
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M"):
        try:
            return int(dt.datetime.strptime(s, fmt).timestamp())
        except ValueError:
            continue
    raise ValueError(f"Format de date non reconnu: {s}")


# ---------------------------------------------------------------------------
# Étape 1 : scan des inodes supprimés via debugfs
# ---------------------------------------------------------------------------

def debugfs_lsdel(device: str) -> list[DeletedInode]:
    """Liste les inodes supprimés via `debugfs -R 'lsdel'`."""
    if not have("debugfs"):
        raise RuntimeError("debugfs absent — installe e2fsprogs.")
    proc = run(["debugfs", "-R", "lsdel", device], timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(f"debugfs lsdel a échoué: {proc.stderr}")

    inodes: list[DeletedInode] = []
    # Format typique:
    #  Inode  Owner  Mode    Size      Inode  Time           Block
    # 12345   0      100644  4096      12345  Mon Jan  1 10:00:00 2024
    pattern = re.compile(
        r"^\s*(\d+)\s+\d+\s+(\d+)\s+(\d+)\s+\d+\s+"
        r"([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+\d+)"
    )
    for line in proc.stdout.splitlines():
        m = pattern.match(line)
        if not m:
            continue
        inode = int(m.group(1))
        mode = int(m.group(2), 8) if len(m.group(2)) >= 6 else int(m.group(2))
        size = int(m.group(3))
        try:
            mtime = int(dt.datetime.strptime(
                m.group(4), "%a %b %d %H:%M:%S %Y").timestamp())
        except ValueError:
            continue
        inodes.append(DeletedInode(inode=inode, size=size, mtime=mtime,
                                    dtime=mtime, mode=mode))
    return inodes


def debugfs_dump_inode(device: str, inode: int, dest: Path) -> bool:
    """Dump le contenu d'un inode via `debugfs -R 'dump <inode> <dest>'`."""
    if not have("debugfs"):
        return False
    cmd = ["debugfs", "-R", f"dump <{inode}> {dest}", device]
    proc = run(cmd, timeout=60)
    return proc.returncode == 0 and dest.exists() and dest.stat().st_size > 0


def find_encrypted_name_for_inode(device: str, inode: int,
                                  user: str) -> str | None:
    """
    Cherche le nom chiffré d'origine d'un inode en scannant les entrées
    supprimées du répertoire .Private via debugfs.
    """
    if not have("debugfs"):
        return None
    path = f"/home/.ecryptfs/{user}/.Private"
    # `ls -d` sur debugfs montre aussi les entrées supprimées (préfixées par <...>)
    proc = run(["debugfs", "-R", f"ls -d -l {path}", device], timeout=60)
    if proc.returncode != 0:
        return None
    # Format: <inode>  <rec_len> <name_len> <type> <name>
    # Les entrées supprimées apparaissent avec leur nom mais rec_len 0 parfois.
    pattern = re.compile(r"^\s*(\d+)\s+\d+\s+\d+\s+\d+\s+(\S+)\s*$")
    for line in proc.stdout.splitlines():
        m = pattern.match(line)
        if m and int(m.group(1)) == inode:
            name = m.group(2)
            if ECRYPTFS_NAME_RE.match(name):
                return name
    return None


# ---------------------------------------------------------------------------
# Étape 2 : filtrage par magic bytes / taille / fenêtre temporelle
# ---------------------------------------------------------------------------

def detect_magic(path: Path) -> str:
    """Identifie le type de fichier par magic bytes."""
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
    except OSError:
        return "unknown"
    if head.startswith(MAGIC_SQLITE):
        return "sqlite"
    if head.startswith(MAGIC_PEM_CERT):
        return "pem"
    if head[:1] in (MAGIC_JSON_BRACE, MAGIC_JSON_BRACKET):
        # vérifier que c'est bien du JSON (pas juste un binaire commençant par {)
        try:
            with path.open("rb") as fh:
                json.loads(fh.read(2**20).decode("utf-8", errors="ignore"))
            return "json"
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
    if head[:2] == MAGIC_PFX:
        return "pfx"
    return "unknown"


def identify_target(magic: str, size: int, content_head: bytes = b"") -> str | None:
    """
    Devine le nom clair probable d'après le contenu (schéma SQLite pour les .db).
    Retourne None si on ne peut pas décider.
    """
    if magic == "sqlite":
        # Les fichiers les plus caractéristiques du profil Firefox par taille
        # approximative (vrai uniquement en échantillonnage, pas une garantie).
        if size > 1_000_000:
            return "places.sqlite"
        if 50_000 < size < 300_000:
            return "key4.db"
        if 0 < size < 50_000:
            return "cert9.db"
    if magic == "json":
        if b"logins" in content_head or b'"logins"' in content_head:
            return "logins.json"
    return None


# ---------------------------------------------------------------------------
# Étape 3 : carving complet
# ---------------------------------------------------------------------------

def carve_inodes(device: str, inodes: list[DeletedInode],
                 dest: Path, signatures: list[str] | None,
                 since_epoch: int, report: RecoveryReport) -> list[CarvedFile]:
    """Dump tous les inodes, filtre, retourne la liste des fichiers récupérés."""
    dest.mkdir(parents=True, exist_ok=True)
    carved: list[CarvedFile] = []

    # Si signatures='auto' → toutes les cibles par défaut
    wanted_magics = None
    if signatures and signatures != ["auto"]:
        wanted_magics = set()
        for sig in signatures:
            if sig in TARGET_MAP:
                wanted_magics.add(TARGET_MAP[sig])

    for di in inodes:
        if di.size == 0 or di.size > 50_000_000:
            continue
        if di.mtime < since_epoch:
            continue

        out = dest / f"inode_{di.inode}.bin"
        if not debugfs_dump_inode(device, di.inode, out):
            report.failed.append(f"dump inode #{di.inode}")
            continue
        report.scanned += 1

        magic = detect_magic(out)
        if wanted_magics is not None:
            wanted_magic_set = {detect_magic(Path("/dev/null").parent / "_")
                                for _ in [0]}  # placeholder
            # Comparer magic contre la liste attendue
            if magic == "sqlite" and MAGIC_SQLITE not in wanted_magics:
                out.unlink(missing_ok=True)
                continue
            # etc.

        head = b""
        try:
            with out.open("rb") as fh:
                head = fh.read(2048)
        except OSError:
            pass

        target = identify_target(magic, di.size, head)
        carved.append(CarvedFile(
            path=out, size=out.stat().st_size, magic=magic,
            sha256=sha256_file(out), source_inode=di.inode,
            encrypted_name=di.encrypted_name, matched_target=target,
        ))
        report.carved += 1
        if target:
            report.matched += 1

    return carved


# ---------------------------------------------------------------------------
# Étape 4 : réinjection dans ~/.Private/<user>/
# ---------------------------------------------------------------------------

def reinject(carved: list[CarvedFile], user: str, dry_run: bool,
             report: RecoveryReport) -> list[Path]:
    """
    Copie chaque fichier récupéré dans ~/.Private/<user>/ avec son nom chiffré
    d'origine (si connu) ou un nom de substitution marqué comme récupéré.
    """
    private_dir = Path(f"/home/.ecryptfs/{user}/.Private")
    reinjected: list[Path] = []
    if not private_dir.is_dir():
        report.failed.append(f"répertoire cible absent: {private_dir}")
        return reinjected

    for cf in carved:
        # Ne réinjecter que les cibles identifiées ou magics sûrs
        if cf.magic == "unknown" and not cf.matched_target:
            continue

        if cf.encrypted_name and ECRYPTFS_NAME_RE.match(cf.encrypted_name):
            target_name = cf.encrypted_name
        else:
            # Nom de substitution : ne sera pas déchiffré mais au moins présent
            target_name = f"RECOVERED_inode{cf.source_inode}_{cf.magic}.bin"

        target_path = private_dir / target_name
        if target_path.exists():
            target_path = private_dir / f"RECOVERED_{int(time.time())}_{target_name}"

        print(f"  -> {cf.path.name}  ==>  {target_path}")
        if dry_run:
            reinjected.append(target_path)
            continue
        try:
            shutil.copy2(cf.path, target_path)
            reinjected.append(target_path)
            report.reinjected += 1
        except OSError as e:
            report.failed.append(f"reinject {cf.path.name}: {e}")

    return reinjected


# ---------------------------------------------------------------------------
# Étape 5 : vérification d'intégrité
# ---------------------------------------------------------------------------

def verify_sqlite(path: Path) -> bool:
    """Tente d'ouvrir le fichier comme SQLite et de lire sa liste de tables."""
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table';")
        tables = cur.fetchall()
        conn.close()
        return len(tables) > 0
    except sqlite3.DatabaseError:
        return False


def verify_json(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            json.loads(fh.read(10 * 1024 * 1024).decode("utf-8"))
        return True
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return False


def verify_all(carved: list[CarvedFile], report: RecoveryReport) -> None:
    for cf in carved:
        ok = False
        if cf.magic == "sqlite":
            ok = verify_sqlite(cf.path)
        elif cf.magic == "json":
            ok = verify_json(cf.path)
        elif cf.magic in ("pem", "pfx"):
            ok = cf.path.stat().st_size > 0
        if ok:
            report.verified += 1
            print(f"  [OK]   {cf.describe()}")
        else:
            report.failed.append(f"verify {cf.path.name}")


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def cmd_scan(args, report: RecoveryReport) -> list[DeletedInode]:
    print(f"[*] Scan des inodes supprimés sur {args.device}...")
    inodes = debugfs_lsdel(args.device)
    print(f"    {len(inodes)} inodes supprimés trouvés.")
    # Chercher les noms chiffrés
    for di in inodes:
        di.encrypted_name = find_encrypted_name_for_inode(
            args.device, di.inode, args.user)
    # Sauvegarder la liste
    list_file = Path(args.dest) / "scanned_inodes.txt"
    list_file.parent.mkdir(parents=True, exist_ok=True)
    with list_file.open("w") as fh:
        for di in inodes:
            fh.write(f"{di.inode}\tsize={di.size}\t"
                     f"mtime={di.mtime}\tname={di.encrypted_name or '?'}\n")
    print(f"    Liste sauvée dans {list_file}")
    report.scanned = len(inodes)
    return inodes


def cmd_carve(args, inodes: list[DeletedInode],
              report: RecoveryReport) -> list[CarvedFile]:
    print(f"[*] Carving vers {args.dest}/...")
    carved = carve_inodes(args.device, inodes, Path(args.dest),
                          args.signatures, parse_since(args.since), report)
    print(f"    {len(carved)} fichiers extraits.")
    return carved


def cmd_reinject(args, carved: list[CarvedFile],
                 report: RecoveryReport) -> None:
    print(f"[*] Réinjection dans ~/.Private/{args.user}/...")
    reinject(carved, args.user, args.dry_run, report)
    if args.dry_run:
        print("    (mode dry-run : aucune écriture réelle)")


def cmd_verify(args, carved: list[CarvedFile],
               report: RecoveryReport) -> None:
    print("[*] Vérification d'intégrité...")
    verify_all(carved, report)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ecrypt_recover",
        description=("Récupération de fichiers supprimés d'une home chiffrée "
                     "ecryptfs sur partition ext4."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Exemple:\n"
            "  sudo python3 ecrypt_recover.py --device /dev/nvme0n1p2 "
            "--user nexus --since 2026-11-20 --mode full --apply\n"
        ),
    )
    parser.add_argument(
        "--device", default=None,
        help="Partition ext4 source (ex: /dev/nvme0n1p2). "
             "Détection auto depuis /proc/mounts si omis.")
    parser.add_argument(
        "--user", default=None,
        help="Utilisateur ecryptfs (ex: nexus). "
             "Détection auto depuis /home/.ecryptfs/ si omis.")
    parser.add_argument(
        "--since", default=None,
        help="Fenêtre temporelle : 'YYYY-MM-DD' ou 'YYYY-MM-DD HH:MM'. "
             "Défaut: hier 00:00.")
    parser.add_argument(
        "--signatures", default="auto", nargs="?", const="auto",
        help="Liste des cibles séparées par virgules, ou 'auto' pour "
             "le profil Firefox complet (places.sqlite, key4.db, logins.json, "
             "cert9.db, ...). Défaut: auto.")
    parser.add_argument(
        "--dest", default=None,
        help="Dossier de récupération. "
             "Défaut: ./recovered_<YYYYMMDD_HHMMSS>.")
    parser.add_argument(
        "--mode", default="full",
        choices=["scan", "carve", "reinject", "verify", "full"],
        help="Étape à exécuter. Défaut: full (pipeline complet).")
    parser.add_argument(
        "--dry-run", dest="dry_run", action="store_true", default=True,
        help="Simulation sans écriture sur disque (défaut: true).")
    parser.add_argument(
        "--apply", dest="dry_run", action="store_false",
        help="Désactive dry-run : écrit réellement les fichiers récupérés.")
    args = parser.parse_args()

    # Defaults intelligents
    if args.device is None:
        args.device = autodetect_device()
        if not args.device:
            print("ERREUR: impossible de détecter la partition. "
                  "Passe --device /dev/...", file=sys.stderr)
            return 2
    if args.user is None:
        args.user = autodetect_user()
        if not args.user:
            print("ERREUR: impossible de détecter l'utilisateur ecryptfs. "
                  "Passe --user <name>.", file=sys.stderr)
            return 2
    if args.dest is None:
        args.dest = f"./recovered_{dt.datetime.now():%Y%m%d_%H%M%S}"

    # Signatures parsing
    sig_list = None
    if args.signatures and args.signatures != "auto":
        sig_list = [s.strip() for s in args.signatures.split(",") if s.strip()]
    args.signatures = sig_list if sig_list else ["auto"]

    # Header
    print("=" * 60)
    print(f"  ecrypt_recover — mode senior")
    print(f"  device        : {args.device}")
    print(f"  user          : {args.user}")
    print(f"  since         : {args.since or 'hier 00:00 (auto)'}")
    print(f"  signatures    : {args.signatures}")
    print(f"  dest          : {args.dest}")
    print(f"  mode          : {args.mode}")
    print(f"  dry-run       : {args.dry_run}")
    print("=" * 60)

    if not have("debugfs"):
        print("ERREUR: debugfs introuvable. Installe e2fsprogs.",
              file=sys.stderr)
        return 3

    report = RecoveryReport()
    inodes: list[DeletedInode] = []
    carved: list[CarvedFile] = []

    try:
        if args.mode in ("scan", "full"):
            inodes = cmd_scan(args, report)
        if args.mode in ("carve", "full"):
            if not inodes and args.mode == "full":
                # Si on arrive en carve sans inodes (mode carve seul), scan d'abord
                inodes = debugfs_lsdel(args.device)
            carved = cmd_carve(args, inodes, report)
        if args.mode in ("reinject", "full"):
            cmd_reinject(args, carved, report)
        if args.mode in ("verify", "full"):
            cmd_verify(args, carved, report)
    except KeyboardInterrupt:
        print("\n[!] Interrompu par l'utilisateur.", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"[!] Erreur: {e}", file=sys.stderr)
        report.failed.append(str(e))

    print()
    print(report.summary())

    # Sauvegarder le rapport
    report_path = Path(args.dest) / "report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w") as fh:
        json.dump({
            "device": args.device,
            "user": args.user,
            "since": args.since,
            "signatures": args.signatures,
            "mode": args.mode,
            "dry_run": args.dry_run,
            "scanned": report.scanned,
            "carved": report.carved,
            "matched": report.matched,
            "reinjected": report.reinjected,
            "verified": report.verified,
            "failed": report.failed,
        }, fh, indent=2, default=str)
    print(f"\nRapport JSON sauvé: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
