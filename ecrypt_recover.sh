#!/usr/bin/env bash
# -*- mode: shell-script; -*-
#
# ecrypt_recover.sh — launcher intelligent pour ecrypt_recover.py
#
# Rôle : pré-vérifications de sécurité, montages en lecture seule,
#        installation optionnelle des outils, appel du module Python.
#
# On est entre pros : ce script est volontairement défensif.
# Tant que tu ne passes pas --apply, il ne touchera rien.

set -euo pipefail

# ---------------------------------------------------------------------------
# Variables par défaut
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_MODULE="${SCRIPT_DIR}/ecrypt_recover.py"
DEST_BASE="${SCRIPT_DIR}/recovered"
LOG_FILE="${SCRIPT_DIR}/ecrypt_recover.log"

# Couleurs (désactivées si non tty)
if [ -t 1 ]; then
    C_RED='\033[0;31m'; C_GRN='\033[0;32m'; C_YEL='\033[1;33m'
    C_BLU='\033[0;34m'; C_RST='\033[0m'
else
    C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_RST=''
fi

log()  { printf "${C_BLU}[*]${C_RST} %s\n" "$*"; }
ok()   { printf "${C_GRN}[OK]${C_RST} %s\n" "$*"; }
warn() { printf "${C_YEL}[!]${C_RST} %s\n" "$*" >&2; }
err()  { printf "${C_RED}[ERR]${C_RST} %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

# ---------------------------------------------------------------------------
# Pré-vérifications
# ---------------------------------------------------------------------------
preflight() {
    log "Pré-vérifications..."

    # 1. Root
    [ "$(id -u)" -eq 0 ] || die "Doit être lancé en root (sudo). \
debugfs refuse de lire un device sinon."

    # 2. Module Python présent
    [ -f "${PY_MODULE}" ] || die "Module Python introuvable: ${PY_MODULE}"

    # 3. Python 3
    command -v python3 >/dev/null 2>&1 || die "python3 absent"
    PY_VER="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
    log "Python détecté: ${PY_VER}"

    # 4. debugfs (e2fsprogs)
    if ! command -v debugfs >/dev/null 2>&1; then
        warn "debugfs absent. Installation e2fsprogs..."
        apt-get update -qq && apt-get install -y -qq e2fsprogs \
            || die "Échec installation e2fsprogs"
    fi
    ok "debugfs disponible: $(command -v debugfs)"

    # 5. extundelete (optionnel mais recommandé)
    if ! command -v extundelete >/dev/null 2>&1; then
        warn "extundelete absent (optionnel). Installation..."
        apt-get install -y -qq extundelete 2>/dev/null \
            || warn "extundelete non installé — on continue sans."
    fi

    # 6. Disque source non monté en RW ? (critique pour ne pas écraser)
    if [ -n "${DEVICE:-}" ]; then
        if grep -q "^${DEVICE} / " /proc/mounts; then
            die "La partition ${DEVICE} est montée en racine (RW). \
Bote sur LIVE USB et ne monte PAS cette partition en écriture."
        fi
        if grep -qE "^${DEVICE} .*rw" /proc/mounts; then
            warn "${DEVICE} est monté en RW. Lecture possible mais \
risque d'écraser des blocs libres. Abort maintenant si pas en live USB."
            sleep 3
        fi
    fi
    ok "Pré-vérifications terminées."
}

# ---------------------------------------------------------------------------
# Aide
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
ecrypt_recover.sh — launcher du module de récupération ecryptfs

Usage:
  sudo ./ecrypt_recover.sh [OPTIONS]

Options (toutes optionnelles — defaults intelligents):
  --device DEV       Partition ext4 source (ex: /dev/nvme0n1p2).
                     Défaut: auto via /proc/mounts.
  --user USER        Utilisateur ecryptfs (ex: nexus).
                     Défaut: auto via /home/.ecryptfs/.
  --since DATE       Fichier modifié après DATE (YYYY-MM-DD [HH:MM]).
                     Défaut: hier 00:00.
  --signatures LIST  Cibles séparées par virgules, ou 'auto'.
                     Défaut: auto (profil Firefox complet).
  --dest DIR         Dossier de récupération.
                     Défaut: ./recovered_<timestamp>.
  --mode MODE        scan | carve | reinject | verify | full.
                     Défaut: full.
  --apply            Écrit réellement (sinon dry-run).
  --install-deps     Installe debugfs + extundelete et quitte.
  -h, --help         Cette aide.

Exemple complet (live USB):
  sudo ./ecrypt_recover.sh --device /dev/nvme0n1p2 --user nexus \
       --since 2026-11-20 --mode full --apply

Exemple safe (juste scanner, ne rien écrire):
  sudo ./ecrypt_recover.sh --device /dev/nvme0n1p2 --mode scan

EOF
    exit 0
}

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
DEVICE=""
USER_NAME=""
SINCE=""
SIGNATURES=""
DEST=""
MODE="full"
APPLY=0
INSTALL_DEPS=0

while [ $# -gt 0 ]; do
    case "$1" in
        --device)       DEVICE="$2"; shift 2 ;;
        --user)         USER_NAME="$2"; shift 2 ;;
        --since)        SINCE="$2"; shift 2 ;;
        --signatures)   SIGNATURES="$2"; shift 2 ;;
        --dest)         DEST="$2"; shift 2 ;;
        --mode)         MODE="$2"; shift 2 ;;
        --apply)        APPLY=1; shift ;;
        --install-deps) INSTALL_DEPS=1; shift ;;
        -h|--help)      usage ;;
        *)              die "Option inconnue: $1 (voir --help)" ;;
    esac
done

# ---------------------------------------------------------------------------
# --install-deps : installe et quitte
# ---------------------------------------------------------------------------
if [ "${INSTALL_DEPS}" -eq 1 ]; then
    log "Installation des dépendances..."
    [ "$(id -u)" -eq 0 ] || die "Besoin de root pour installer."
    apt-get update -qq
    apt-get install -y -qq e2fsprogs extundelete python3
    ok "Dépendances installées."
    exit 0
fi

# ---------------------------------------------------------------------------
# Lancement
# ---------------------------------------------------------------------------
preflight

# Exporter les vars pour le module Python
PY_ARGS=()
[ -n "${DEVICE}" ]     && PY_ARGS+=(--device "${DEVICE}")
[ -n "${USER_NAME}" ]  && PY_ARGS+=(--user "${USER_NAME}")
[ -n "${SINCE}" ]      && PY_ARGS+=(--since "${SINCE}")
[ -n "${SIGNATURES}" ] && PY_ARGS+=(--signatures "${SIGNATURES}")
[ -n "${DEST}" ]       && PY_ARGS+=(--dest "${DEST}")
PY_ARGS+=(--mode "${MODE}")
[ "${APPLY}" -eq 1 ]   && PY_ARGS+=(--apply)

log "Démarrage du module Python..."
log "Args: ${PY_ARGS[*]}"

# Tee dans le log
python3 "${PY_MODULE}" "${PY_ARGS[@]}" 2>&1 | tee "${LOG_FILE}"
RC=${PIPESTATUS[0]}

if [ "${RC}" -eq 0 ]; then
    ok "Récupération terminée. Voir le log: ${LOG_FILE}"
else
    err "Échec (code ${RC}). Voir le log: ${LOG_FILE}"
fi

exit "${RC}"
