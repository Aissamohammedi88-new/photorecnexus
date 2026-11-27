# ecrypt_recover — Mode d'emploi

Module de récupération de fichiers supprimés sur une **partition ext4** hébergeant
une **home chiffrée ecryptfs** (Ubuntu "Encrypt my home folder", Linux Mint, etc.).

Conçu pour le cas typique : *"un script a supprimé mon profil Firefox / mes
sauvegardes, Timeshift ne couvre pas /home, je veux juste revenir à l'état
d'hier."*

---

## Pourquoi ce module existe

| Outil | Pourquoi ça ne suffit pas dans ton cas |
|-------|----------------------------------------|
| Timeshift | Ne sauvegarde jamais `/home` (config par défaut). |
| `extundelete` simple | Retrouve les fichiers en clair ; sur ecryptfs, ils sont chiffrés. |
| PhotoRec | Récupère des blobs chiffrés illisibles sans la clé ecryptfs. |
| `rm` depuis le bureau | Pas de corbeille, suppression immédiate. |

**La combine** que fait ce module :
1. `debugfs` énumère les inodes supprimés (toujours présent, paquet `e2fsprogs`).
2. Dump du contenu de chaque inode candidat via `debugfs -R 'dump <inode>'`.
3. Filtrage par magic bytes + taille + fenêtre temporelle.
4. Réinjection dans `~/.Private/<user>/` avec le **nom chiffré d'origine** quand il
   est retrouvable dans le journal de répertoire ext4.
5. Au prochain montage ecryptfs (login normal), les fichiers réinjectés sont
   **déchiffrés automatiquement** avec la passphrase d'enveloppe de la session.

---

## Fichiers livrés

- `ecrypt_recover.py` — module Python (le moteur).
- `ecrypt_recover.sh` — launcher shell (pré-vérifs + appel du module).
- `README.md` — ce document.

---

## Pré-requis

- Un **live USB Ubuntu / Mint** (fortement recommandé). Ne lance PAS ce module
  depuis le système installé si tu peux l'éviter : chaque seconde passée à
  écrire sur le disque réduit la probabilité de récupération.
- `python3`, `debugfs` (`e2fsprogs`), et idéalement `extundelete`.
- Connaître le **mot de passe de login** de l'utilisateur `nexus` (nécessaire
  plus tard pour remonter ecryptfs et déchiffrer les fichiers réinjectés).

---

## Procédure complète (recommandée)

### 1. Prépare le live USB

```bash
# Sur un autre PC, télécharge Ubuntu 24.04 ISO, grave avec :
sudo dd if=ubuntu-24.04.iso of=/dev/sdX bs=4M status=progress conv=fsync
```

Bote dessus, choisis "Try Ubuntu without installing".

### 2. Identifie la partition cible

```bash
sudo lsblk -f
sudo blkid
```

Repère la partition ext4 de ta home (ou racine si home intégrée).
Ici on suppose `/dev/nvme0n1p2` (UUID `b8061bda-...`).

### 3. NE MONTE PAS cette partition en écriture

Le module va la lire en mode raw (via `debugfs`), elle n'a pas besoin d'être
montée. Si elle s'est montée automatiquement, démonte-la :

```bash
sudo umount /dev/nvme0n1p2 2>/dev/null || true
```

### 4. Récupère les scripts

Copie `ecrypt_recover.py` + `ecrypt_recover.sh` sur une clé USB, branche-la,
puis :

```bash
mkdir -p ~/recovery && cd ~/recovery
cp /media/ubuntu/TA-CLÉ/ecrypt_recover.* .
chmod +x ecrypt_recover.sh
```

### 5. Installe les dépendances

```bash
sudo apt update
sudo apt install -y e2fsprogs extundelete python3
```

Ou directement :

```bash
sudo ./ecrypt_recover.sh --install-deps
```

### 6. Scan seul d'abord (dry-run, aucune écriture)

```bash
sudo ./ecrypt_recover.sh \
    --device /dev/nvme0n1p2 \
    --user nexus \
    --since 2026-11-20 \
    --mode scan
```

Tu obtiens un fichier `scanned_inodes.txt` listant tous les inodes supprimés
depuis hier, avec leur taille et leur nom chiffré s'il a été retrouvé.

### 7. Pipeline complet en dry-run

```bash
sudo ./ecrypt_recover.sh \
    --device /dev/nvme0n1p2 \
    --user nexus \
    --since 2026-11-20 \
    --mode full
```

Le `--mode full` exécute scan → carve → reinject (simulé) → verify.
Aucun fichier n'est écrit sur le disque d'origine. Tout va dans
`./recovered_<timestamp>/`.

### 8. Si le dry-run te convient → `--apply`

```bash
sudo ./ecrypt_recover.sh \
    --device /dev/nvme0n1p2 \
    --user nexus \
    --since 2026-11-20 \
    --mode full \
    --apply
```

Cette fois les fichiers récupérés sont **réinjectés** dans
`/home/.ecryptfs/nexus/.Private/`.

### 9. Vérifie que la passphrase ecryptfs est récupérable

Avant de démonter, vérifie que tu peux encore déchiffrer la home :

```bash
# Sur le système installé, après redémarrage :
ecryptfs-unwrap-passphrase ~/.ecryptfs/wrapped-passphrase
```

Si ça te demande ta passphrase de login et te rend une longue chaîne
hexadécimale → OK, les fichiers réinjectés seront déchiffrables.
Si ça échoue, le `wrapped-passphrase` est perdu et les fichiers réinjectés
resteront indéchiffrables.

### 10. Redémarre normalement et connecte-toi

Au login, ecryptfs monte `.Private` → `/home/nexus`. Les fichiers réinjectés
apparaissent alors en clair. Vérifie :

```bash
ls ~/.mozilla/firefox/*.default-release/
sqlite3 ~/.mozilla/firefox/*.default-release/places.sqlite \
    "SELECT count(*) FROM moz_bookmarks;"
```

---

## Les 7 paramètres (rappel)

| # | Flag | Défaut intelligent | Rôle |
|---|------|-------------------|------|
| 1 | `--device` | auto via `/proc/mounts` | Partition ext4 source. |
| 2 | `--user` | auto via `/home/.ecryptfs/` | Utilisateur ecryptfs. |
| 3 | `--since` | hier 00:00 | Fenêtre temporelle de filtre. |
| 4 | `--signatures` | `auto` (profil Firefox) | Cibles à récupérer. |
| 5 | `--dest` | `./recovered_<ts>` | Dossier de sortie. |
| 6 | `--mode` | `full` | `scan|carve|reinject|verify|full`. |
| 7 | `--dry-run` / `--apply` | dry-run par défaut | Écriture réelle ou non. |

---

## Cibles par défaut (`signatures=auto`)

Le profil Firefox complet :

- `places.sqlite` → marque-pages, historique
- `key4.db` → **mots de passe** (avec `logins.json`)
- `logins.json` → liste des mots de passe
- `cert9.db` → certificats clients
- `key3.db` → ancien format (pré-Firefox 58)
- `signons.sqlite` → ancien format mots de passe
- `formhistory.sqlite` → formulaires
- `cookies.sqlite` → cookies
- `permissions.sqlite` → permissions sites
- `content-prefs.sqlite` → prefs par site
- `favicons.sqlite` → favicons
- `protections.sqlite` → trackers bloqués
- `handlers.json` → associations de protocoles
- `prefs.js` → préférences

Pour étendre à d'autres fichiers (documents, etc.), passe `--signatures`
avec une liste explicite, ou modifie `TARGET_MAP` dans `ecrypt_recover.py`.

---

## Limitations assumées (parlons cash)

1. **Pas de garantie 100 %**. Si les blocs ont été réalloués et écrasés,
   les données sont parties pour de bon. Le taux de réussite dépend du temps
   écoulé et de l'activité disque.
2. **ecryptfs chiffre les noms de fichiers**. Le module essaie de retrouver
   le nom chiffré d'origine via `debugfs ls -d`, mais ce n'est pas toujours
   possible (surtout après plusieurs `fsync`). En cas d'échec, le fichier est
   réinjecté avec un nom de substitution `RECOVERED_inode*_<magic>.bin` qui
   **ne sera pas déchiffré** mais restera au moins présent pour examen
   manuel.
3. **`debugfs lsdel` ne voit que les inodes supprimés dont l'entrée
   directory n'a pas été recyclée**. Pour les supprimés anciens, il faut
   fouiller le journal JBD2 — non implémenté ici pour rester portable.
4. **Performance** : un scan complet sur un SSD 1 To peut prendre 30-60 min.
   Patience.

---

## Récupération alternative : Firefox Sync

Si tu avais un compte Firefox connecté avant la perte :

1. Va sur https://accounts.firefox.com
2. Connecte-toi avec ton email et mot de passe Firefox.
3. Si Sync était activé, tes mots de passe et marque-pages sont dans le cloud.
4. Sur une nouvelle install Firefox, connecte le même compte → tout
   re-télécharge.

Ça ne remplace pas ce module (les fichiers locaux effacés restent effacés),
mais ça dépanne pour les identifiants.

---

## Plan B : backup externe

Vérifie si tu as une de ces sources annexes :

- Disque USB de backup automatique (Déjà Dup, Back In Time, Borg)
- `.mozilla/firefox/*.default-release-<old>/` (Firefox crée parfois un profil
  `-old` à la mise à jour)
- `/var/backups/` (snapshots système Debian/Ubuntu)
- `~/.cache/mozilla/firefox/` (cache qui peut contenir des copies partielles)

```bash
# À lancer sur le système installé ou sur la partition montée :
sudo find / -name "*.default-release*" 2>/dev/null
sudo find / -name "logins.json" 2>/dev/null
sudo find / -name "key4.db" 2>/dev/null
```

---

## Pour l'avenir — backup correct

Timeshift seul ne suffit pas. Installe en plus un backup qui couvre `/home` :

| Outil | Pourquoi |
|-------|----------|
| **Borg + Borgmatic** | Dédu, compression, chiffré, automatisable via cron. |
| **Restic** | Plus simple, supporte S3/B2/Backblaze. |
| **Déjà Dup** | GUI GNOME, sauvegarde quotidienne vers USB/cloud. |
| **Kopia** | GUI + repo dédupliqué chiffré. |

Config recommandée : Borg quotidien vers un disque USB externe, avec 7
rétentions journalières, 4 hebdo, 6 mensuelles.

---

## Que faire si le module échoue

1. Vérifie le log : `ecrypt_recover.log` dans le dossier des scripts.
2. Si `debugfs` dit `Filesystem has unsupported feature(s)` → partition
   probablement Btrfs ou ZFS, pas ext4. Le module ne marche pas dans ce cas.
3. Si la passphrase d'enveloppe ne peut pas être unwrappée → la home est
   perdue même si on récupère les fichiers chiffrés.
4. Si tu vois des fichiers récupérés mais que `verify` échoue → les blocs
   ont été partiellement écrasés. Données compromises.

---

## Résumé exécutif

```
1. Live USB, ne monte pas la partition en RW.
2. sudo ./ecrypt_recover.sh --device /dev/nvme0n1p2 --user nexus \
     --since 2026-11-20 --mode full            # dry-run d'abord
3. Vérifie ./recovered_<ts>/report.json
4. sudo ./ecrypt_recover.sh ... --mode full --apply   # si OK
5. Redémarre, login normal, ecryptfs déchiffre automatiquement.
6. Vérifie ~/.mozilla/firefox/*.default-release/
```

Bonne récupération.
