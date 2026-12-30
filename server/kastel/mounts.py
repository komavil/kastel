"""Ouverture d'un point de restauration en lecture seule, sans restaurer la VM.

Le moteur (« kastel mount », FUSE) présente les disques du point comme des fichiers disk-<clé>.img, reconstitués à la demande depuis les
blocs du dépôt. Leur contenu vient de la VM : le noyau de l'appliance n'en monte rien et n'en lit pas la table de partitions. Volumes
(partitions MBR / GPT, LVM2), dossiers et fichiers sont lus dans un bac à sable (bacasable.py) : ext2/3/4 et XFS (journal non rejoué),
FAT, NTFS. Les autres systèmes de fichiers sont signalés, pas lus.

Chaque montage est une « session de navigation » : identifiant, volumes, expiration après 2 h sans accès."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time

from . import bacasable, config, db, engine, travaux

log = logging.getLogger('kastel.montages')

IDLE = 2 * 3600
_sessions: dict[str, dict] = {}
_lock = threading.RLock()
SANS_FICHIERS = {'swap', 'inconnu'}


class MountError(RuntimeError):
    pass


def _run(cmd: list[str], timeout=120, check=True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise MountError(f'{cmd[0]} : {(r.stderr or r.stdout).strip()[:300]}')
    return r.stdout


def open_point(point_id: str, actor: str, indexation: bool = False) -> dict:
    """Ouvre un point et relève ses volumes ; renvoie la session de navigation. `indexation` : session à part, invisible de
    l'interface."""
    with _lock:
        for s in _sessions.values():
            if s['point_id'] == point_id and s['state'] == 'prêt' and not indexation and not s['indexation']:
                s['seen'] = time.time()
                return s
    p = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (point_id,))
    if not p:
        raise MountError('point inconnu ou supprimé')
    if travaux.en_pause() and not travaux.courant():
        raise travaux.EnPause()
    repo = db.one('SELECT * FROM repository WHERE id=?', (p['repository_id'],))
    from . import repos
    repos.mount(repo)
    mid = db.new_id('m')
    base = os.path.join(config.MONTAGES, mid)
    disks_dir = os.path.join(base, 'disques')
    os.makedirs(disks_dir, exist_ok=True)
    s = {'id': mid, 'point_id': point_id, 'vm_uuid': p['vm_uuid'], 'vm_name': p['vm_name'], 'base': base,
         'state': 'montage', 'volumes': [], 'disques': [], 'proc': None, 'passfile': None,
         'created': time.time(), 'seen': time.time(), 'actor': actor, 'errors': [], 'indexation': indexation}
    # ouvert depuis l'interface : annoncé (kastel/travaux.py) ; ouvert par une session, qui est déjà annoncée
    s['travail'] = None if travaux.courant() else travaux.ouvrir('navigation')
    with _lock:
        _sessions[mid] = s
    try:
        proc, pf = engine.spawn(repo, ['mount', '--vm', p['vm_uuid'], '--point', point_id, '--mountpoint', disks_dir])
        s['proc'], s['passfile'] = proc, pf
        manifest = json.loads(p['manifest'])
        want = [f'disk-{d["key"]}.img' for d in manifest['vm']['disks']]
        t0 = time.time()
        while not all(os.path.exists(os.path.join(disks_dir, w)) for w in want):
            if proc.poll() is not None:
                raise MountError('montage du point refusé par le moteur : ' +
                                 proc.stderr.read().decode(errors='replace')[-300:])
            if time.time() - t0 > 60:
                raise MountError('montage du point : délai dépassé')
            time.sleep(0.3)
        disques = manifest['vm']['disks']
        s['disques'] = [os.path.join(disks_dir, w) for w in want]
        volumes, erreurs = bacasable.examiner(s['disques'])
        s['errors'] += erreurs
        for v in volumes:
            d = disques[v['disque']]
            _add_volume(s, v, f'LVM {v["lv"]}' if 'lv' in v else f'{d["label"]} – partition {v["partition"]}', d['key'])
        s['state'] = 'prêt'
        db.audit(actor, '-', 'fichiers.monter', p['vm_name'], {'point': point_id, 'volumes': len(s['volumes'])})
        return s
    except BaseException as e:
        s['state'] = 'échec'
        s['errors'].append(str(e))
        close(mid)
        if isinstance(e, bacasable.BacASableError):
            raise MountError(str(e)) from None
        raise


def _add_volume(s: dict, v: dict, label: str, disk_key):
    vol = {'id': str(len(s['volumes'])), 'n': v['n'], 'fstype': v['type'], 'label': v['etiquette'], 'uuid': v['uuid'], 'name': label,
           'size': v['taille'], 'disk_key': disk_key, 'lisible': v['type'] in bacasable.LUS}
    # clé stable du volume, celle de l'index des fichiers (fileindex) : la recherche renvoie cette clé
    vol['key'] = label + (f' ({vol["label"]})' if vol['label'] else '')
    if vol['lisible'] and not s['indexation']:                 # l'indexation a ses propres erreurs
        try:
            # essai d'ouverture, qui dit aussi ce que le volume est dans l'invité (filerestore.guest_roots)
            if v['type'] == 'ntfs':
                vol['windows'] = bacasable.lister(s['disques'], v['n'], 'Windows/System32') is not None
            else:
                lu = bacasable.apercu(s['disques'], v['n'], 'etc/fstab', 1 << 16)
                vol['fstab'] = lu[1].decode('utf-8', 'replace') if lu else None
        except bacasable.BacASableError as e:
            vol['lisible'], vol['error'] = False, str(e)
    elif not vol['lisible'] and v['type'] not in SANS_FICHIERS:
        vol['error'] = f'système de fichiers {v["type"]} non lu : restaurer le disque ou la VM'
    s['volumes'].append(vol)


def get(mid: str) -> dict:
    with _lock:
        s = _sessions.get(mid)
    if not s or s['state'] != 'prêt' or s['indexation']:
        raise MountError('session de navigation inconnue ou fermée')
    s['seen'] = time.time()
    if s['travail']:
        s['travail'].avance()
    return s


def public(s: dict) -> dict:
    return {'id': s['id'], 'point_id': s['point_id'], 'vm_uuid': s['vm_uuid'], 'vm_name': s['vm_name'],
            'state': s['state'], 'errors': s['errors'], 'created': int(s['created']),
            'volumes': [{k: v[k] for k in ('id', 'key', 'fstype', 'label', 'name', 'size', 'disk_key')} |
                        {'browsable': v['lisible'], 'error': v.get('error')} for v in s['volumes']]}


def close(mid: str):
    with _lock:
        s = _sessions.pop(mid, None)
    if not s:
        return
    try:
        _demonter(s)
    finally:
        if s.get('travail'):
            s['travail'].fermer()


def _demonter(s: dict):
    p = s.get('proc')
    if p and p.poll() is None:
        subprocess.run(['fusermount3', '-u', os.path.join(s['base'], 'disques')], capture_output=True, timeout=60)
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
    if s.get('passfile') and os.path.exists(s['passfile']):
        os.unlink(s['passfile'])
    shutil.rmtree(s['base'], ignore_errors=True)


def list_sessions() -> list[dict]:
    with _lock:
        return [public(s) for s in _sessions.values() if not s['indexation']]


def reaper():
    while True:
        time.sleep(60)
        try:
            with _lock:
                old = [k for k, s in _sessions.items() if time.time() - s['seen'] > IDLE]
            for k in old:
                close(k)
        except Exception:  # noqa: BLE001 - ne s'arrête jamais en silence
            log.exception('fermeture des montages inutilisés')


def fermer_tout():
    """Arrêt du service : un redémarrage du système seul garde le noyau, donc ses montages."""
    with _lock:
        ids = list(_sessions)
    for k in ids:
        try:
            close(k)
        except (OSError, subprocess.SubprocessError) as e:
            log.warning('montage %s mal fermé : %s', k, e)


def nettoyer_restes():
    """Démarrage du service, avant tout montage : restes d'un arrêt brutal."""
    try:
        with open('/proc/mounts', encoding='utf-8') as f:
            montes = [l.split()[1] for l in f if l.split()[1].startswith(config.MONTAGES + '/')]
        for mp in reversed(montes):
            _run(['umount', '-l', mp], check=False)
        if os.path.isdir(config.MONTAGES):
            for n in os.listdir(config.MONTAGES):
                d = os.path.join(config.MONTAGES, n)
                if re.fullmatch(r'm[0-9a-f]{16}', n) and not any(os.path.ismount(x) for x in (d, os.path.join(d, 'disques'))):
                    shutil.rmtree(d, ignore_errors=True)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        log.warning('restes de montages non nettoyés : %s', e)


def volume(s: dict, vol_id: str) -> dict:
    vol = next((v for v in s['volumes'] if vol_id in (v['id'], v['key']) and v['lisible']), None)
    if not vol:
        raise MountError('volume non navigable')
    return vol


def relatif(rel: str) -> str:
    """Chemin dans un volume, sans barre au début ni « .. » ; un lien dans le chemin est refusé dans le bac à sable."""
    if '\0' in rel or '..' in rel.split('/'):
        raise MountError('chemin hors du volume')
    return os.path.normpath('/' + rel.strip('/')).lstrip('/')
