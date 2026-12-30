"""SLA déclaratifs : fréquence, rétention, dépôt cible, test de restaurabilité ; affectés à une VM, un dossier (ou
un centre de données), une étiquette vCenter ou une règle sur le nom des VM (0.6.2). Les nouvelles VM héritent du SLA
sans action. Objectifs de reprise (colonne recovery, 0.6.2 : niveau Bronze/Silver/Gold/Platinum, RPO/RTO visés,
rétention mensuelle/annuelle, copie hors site, PCA) : validés par reprise.py.

Résolution, par VM : affectation directe > étiquette > règle sur le nom > dossier le plus proche (puis ses parents,
jusqu'au centre de données). L'état est reflété dans vCenter par l'étiquette de la catégorie « kastel-sla » (une par
VM), visible dans le vSphere Client et le plugin kastel."""
from __future__ import annotations

import fnmatch
import json
import re
import time

from pyVmomi import vim

from . import coherence, db, vsphere

NOM = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$')
MOTIF_NOM = re.compile(r'^[A-Za-z0-9 _.*?-]{1,100}$')


def nom_correspond(motif: str, nom: str) -> bool:
    """Règle sur le nom : * = toute suite de caractères, ? = un caractère ; sans casse, nom entier."""
    return fnmatch.fnmatchcase(nom.lower(), motif.lower())


class SlaError(ValueError):
    pass


def validate(d: dict, old_gp: dict | None = None) -> dict:
    out = {}
    if not NOM.fullmatch(d.get('name') or ''):
        raise SlaError('nom : lettres, chiffres, espace, . _ - (63 caractères)')
    out['name'] = d['name']
    for k, lo, hi in (('frequency_hours', 1, 24 * 31), ('retention_points', 1, 10000), ('retention_days', 0, 3650),
                      ('verify_every_days', 0, 365)):
        try:
            v = int(d.get(k, {'frequency_hours': 24, 'retention_points': 14, 'retention_days': 0,
                              'verify_every_days': 1}[k]))
        except (TypeError, ValueError):
            raise SlaError(f'{k} : entier attendu') from None
        if not lo <= v <= hi:
            raise SlaError(f'{k} : entre {lo} et {hi}')
        out[k] = v
    if not db.one('SELECT 1 FROM repository WHERE id=?', (d.get('repository_id'),)):
        raise SlaError('dépôt cible inconnu')
    out['repository_id'] = d['repository_id']
    w = d.get('window_start') or None
    if w and not re.fullmatch(r'^([01]\d|2[0-3]):[0-5]\d$', w):
        raise SlaError('début de fenêtre : HH:MM')
    out['window_start'] = w
    tn = d.get('test_network') or None
    if tn and not re.fullmatch(r'^[A-Za-z0-9 _.()-]{1,80}$', tn):
        raise SlaError('réseau de test invalide')
    out['test_network'] = tn
    try:
        gp = coherence.validate(d, old_gp)
    except coherence.CoherenceError as e:
        raise SlaError(str(e)) from None
    out['guest_processing'] = json.dumps(gp, ensure_ascii=False, sort_keys=True)
    out['quiesce'] = 0 if gp['app_consistency'] == 'disabled' else 1
    out['index_files'] = 1 if d.get('index_files', True) else 0
    out['enabled'] = 1 if d.get('enabled', True) else 0
    from . import reprise
    rc = d.get('recovery') or {}
    if isinstance(rc, str):
        rc = json.loads(rc or '{}')
    try:
        out['recovery'] = json.dumps(reprise.valider_recovery(rc, out['frequency_hours'], out['repository_id']),
                                     ensure_ascii=False, sort_keys=True)
    except reprise.RepriseError as e:
        raise SlaError(str(e)) from None
    return out


def _passwords(sid: str, d: dict) -> list[str]:
    """Mots de passe des comptes invités (jamais relus par l'API) : valeur = remplacé, chaîne vide = effacé,
    absent ou None = inchangé. Renvoie les changements pour l'audit (sans valeur)."""
    changed = []
    for kind in ('windows', 'linux'):
        pw = d.get(f'guest_password_{kind}')
        if pw is None:
            continue
        if len(pw) > 500:
            raise SlaError('mot de passe invité : 500 caractères au plus')
        if pw:
            db.write_secret(coherence.secret_key(sid, kind), pw)
            changed.append(f'mot de passe {kind} remplacé')
        else:
            db.delete_secret(coherence.secret_key(sid, kind))
            changed.append(f'mot de passe {kind} effacé')
    return changed


def public(s: dict) -> dict:
    """Ligne de SLA pour l'API : réglages de traitement invité à plat, mots de passe signalés (jamais renvoyés)."""
    out = {k: v for k, v in s.items() if k not in ('guest_processing', 'recovery')}
    out['recovery'] = json.loads(s.get('recovery') or '{}')
    out.update(coherence.options(s))
    for kind in ('windows', 'linux'):
        out[f'guest_password_{kind}_set'] = bool(db.read_secret(coherence.secret_key(s['id'], kind)))
    return out


def create(d: dict, actor: str) -> str:
    v = validate(d)
    if db.one('SELECT 1 FROM sla WHERE name=?', (v['name'],)):
        raise SlaError('un SLA de ce nom existe')
    sid = db.new_id('l')
    db.x('INSERT INTO sla(id, name, frequency_hours, retention_points, retention_days, repository_id, window_start, '
         'verify_every_days, test_network, quiesce, index_files, enabled, created, guest_processing, recovery) '
         'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
         (sid, v['name'], v['frequency_hours'], v['retention_points'], v['retention_days'], v['repository_id'],
          v['window_start'], v['verify_every_days'], v['test_network'], v['quiesce'], v['index_files'],
          v['enabled'], int(time.time()), v['guest_processing'], v['recovery']))
    pw = _passwords(sid, d)
    db.audit(actor, '-', 'sla.creer', v['name'], {**v, 'guest_processing': json.loads(v['guest_processing']),
                                                 'recovery': json.loads(v['recovery']),
                                                 **({'comptes': pw} if pw else {})})
    return sid


def update(sid: str, d: dict, actor: str):
    old = db.one('SELECT * FROM sla WHERE id=?', (sid,))
    if not old:
        raise SlaError('SLA inconnu')
    base = {k: val for k, val in old.items() if k not in ('quiesce', 'guest_processing')}
    if d.get('recovery') is None:
        d = {**d, 'recovery': old.get('recovery') or '{}'}
    v = validate({**base, **d}, coherence.options(old))
    if v['name'] != old['name'] and db.one('SELECT 1 FROM sla WHERE name=?', (v['name'],)):
        raise SlaError('un SLA de ce nom existe')
    og, ng = coherence.options(old), json.loads(v['guest_processing'])
    for kind in ('windows', 'linux'):        # le mot de passe enregistré n'est jamais envoyé sous un autre compte
        cle, u = coherence.secret_key(sid, kind), f'guest_user_{kind}'
        if (og.get(u) or '') != (ng.get(u) or '') and d.get(f'guest_password_{kind}') is None and db.read_secret(cle):
            if ng.get(u):
                raise SlaError(f'compte invité {kind} modifié : ressaisir son mot de passe')
            db.delete_secret(cle)
    db.x('UPDATE sla SET name=?, frequency_hours=?, retention_points=?, retention_days=?, repository_id=?, '
         'window_start=?, verify_every_days=?, test_network=?, quiesce=?, index_files=?, enabled=?, '
         'guest_processing=?, recovery=? WHERE id=?',
         (v['name'], v['frequency_hours'], v['retention_points'], v['retention_days'], v['repository_id'],
          v['window_start'], v['verify_every_days'], v['test_network'], v['quiesce'], v['index_files'],
          v['enabled'], v['guest_processing'], v['recovery'], sid))
    ch = {k: v[k] for k in v if v[k] != old.get(k) and k not in ('guest_processing', 'recovery')}
    if json.loads(v['recovery']) != json.loads(old.get('recovery') or '{}'):
        ch['recovery'] = json.loads(v['recovery'])
    ch.update({k: ng[k] for k in ng if ng[k] != og.get(k)})
    pw = _passwords(sid, d)
    if pw:
        ch['comptes'] = pw
    db.audit(actor, '-', 'sla.modifier', v['name'], ch)


def delete(sid: str, actor: str):
    old = db.one('SELECT * FROM sla WHERE id=?', (sid,))
    if not old:
        raise SlaError('SLA inconnu')
    db.x('DELETE FROM sla WHERE id=?', (sid,))
    for kind in ('windows', 'linux'):
        db.delete_secret(coherence.secret_key(sid, kind))
    db.x('UPDATE vm SET sla_id=NULL, sla_source=NULL WHERE sla_id=?', (sid,))
    db.audit(actor, '-', 'sla.supprimer', old['name'])


def assign(sla_id: str | None, vcenter_id: str, kind: str, ref: str, label: str, actor: str):
    """kind : vm (moid), folder (moid de dossier ou de centre de données), tag (id d'étiquette), name (motif sur le
    nom des VM : * et ?, sans casse, 0.6.2), pool (moid d'un pool de ressources ou d'une vApp vCenter ; le pool
    racine d'un cluster vaut pour le cluster) ; Proxmox VE (vcenter_id = id du cluster) : pve-guest (vmid), pve-tag
    (étiquette), pve-pool (pool). sla_id None : retire l'affectation."""
    if kind not in ('vm', 'folder', 'tag', 'name', 'pool', 'pve-guest', 'pve-tag', 'pve-pool'):
        raise SlaError('affectation : vm, folder, tag, name ou pool (Proxmox VE : pve-guest, pve-tag, pve-pool)')
    if kind == 'pool' and not re.fullmatch(r'^resgroup-v?[0-9]{1,12}$', ref or ''):
        raise SlaError('pool de ressources ou vApp : identifiant vCenter attendu (resgroup-N, resgroup-vN)')
    if kind == 'name':
        if not MOTIF_NOM.fullmatch(ref or '') or not ref.strip('*?'):
            raise SlaError('règle sur le nom : lettres, chiffres, espace, . _ - et les jokers * ? (100 caractères)')
    elif not re.fullmatch(r'^[A-Za-z0-9:_.+-]{1,200}$', ref or ''):
        raise SlaError('référence d\'objet invalide')
    db.x('DELETE FROM sla_assignment WHERE vcenter_id=? AND kind=? AND ref=?', (vcenter_id, kind, ref))
    if sla_id:
        s = db.one('SELECT name FROM sla WHERE id=?', (sla_id,))
        if not s:
            raise SlaError('SLA inconnu')
        db.x('INSERT INTO sla_assignment(id, sla_id, vcenter_id, kind, ref, label, created) VALUES(?,?,?,?,?,?,?)',
             (db.new_id('a'), sla_id, vcenter_id, kind, ref, label[:200], int(time.time())))
    db.audit(actor, '-', 'sla.affecter', label, {'sla': sla_id, 'objet': kind, 'ref': ref})


def resolve(inv: list[dict], parents: dict, tag_members: dict[str, list[str]], assignments: list[dict],
            pool_parents: dict[str, str | None] | None = None) -> dict[str, tuple[str, str]]:
    """moid de VM → (sla_id, source lisible). Fonction pure (testée sans vCenter). Priorité : VM, étiquette, règle
    sur le nom, pool de ressources (le plus proche de la VM, sous-pools compris), dossier."""
    direct = {a['ref']: a for a in assignments if a['kind'] == 'vm'}
    folders = {a['ref']: a for a in assignments if a['kind'] == 'folder'}
    pools = {a['ref']: a for a in assignments if a['kind'] == 'pool'}
    pool_parents = pool_parents or {}
    # règles sur le nom : la plus précise d'abord (le plus de caractères hors jokers), puis par ordre alphabétique
    rules = sorted((a for a in assignments if a['kind'] == 'name'),
                   key=lambda a: (-len(a['ref'].replace('*', '').replace('?', '')), a['ref']))
    by_tag: dict[str, dict] = {}
    for a in assignments:
        if a['kind'] == 'tag':
            for m in tag_members.get(a['ref'], []):
                by_tag.setdefault(m, a)
    out = {}
    for vm in inv:
        a = direct.get(vm['moid'])
        if a:
            out[vm['moid']] = (a['sla_id'], 'VM')
            continue
        a = by_tag.get(vm['moid'])
        if a:
            out[vm['moid']] = (a['sla_id'], f'étiquette {a["label"]}')
            continue
        a = next((r for r in rules if nom_correspond(r['ref'], vm['name'])), None)
        if a:
            out[vm['moid']] = (a['sla_id'], f'règle {a["ref"]}')
            continue
        rp, seen = vm.get('pool'), 0
        while rp and seen < 64 and rp not in pools:
            rp = pool_parents.get(rp)
            seen += 1
        if rp in pools:
            out[vm['moid']] = (pools[rp]['sla_id'], f'pool {pools[rp]["label"]}')
            continue
        p = vm['parent']
        seen = 0
        while p and seen < 64:
            if p in folders:
                out[vm['moid']] = (folders[p]['sla_id'], f'dossier {folders[p]["label"]}')
                break
            p = parents.get(p)
            seen += 1
    return out


def datacenter_of(moid: str | None, parents: dict) -> str | None:
    """Centre de données (moid « datacenter-N ») qui contient l'objet, en remontant les parents."""
    n = 0
    while moid and n < 64:
        if moid.startswith('datacenter-'):
            return moid
        moid = parents.get(moid)
        n += 1
    return None


def sync(vc: dict, log=lambda m: None) -> dict:
    """Inventaire de vCenter → table vm ; résolution des SLA ; étiquettes kastel-sla mises en accord."""
    c = vsphere.Conn(vc)
    try:
        # VM système du cluster vSphere (vCLS) : jamais protégées
        inv = [vm for vm in c.inventory() if not vm['name'].startswith('vCLS-')]
        parents = c.parent_map()
        for dc in c.view(vim.Datacenter):
            parents[dc.vmFolder._moId] = dc._moId
        assigns = db.q('SELECT * FROM sla_assignment WHERE vcenter_id=?', (vc['id'],))
        tag_ids = [a['ref'] for a in assigns if a['kind'] == 'tag']
        members = c.tagged_objects(tag_ids) if tag_ids else {}
        scope = set(json.loads(vc.get('scope') or '[]'))
        if scope:
            dcs = {dc._moId: dc.name for dc in c.view(vim.Datacenter)}
            inv = [vm for vm in inv if dcs.get(datacenter_of(vm['parent'], parents)) in scope]
        pool_parents = {}
        if any(a['kind'] == 'pool' for a in assigns):
            pools = c.resource_pools()
            vu = int(time.time())
            pool_parents = {p['moid']: p['parent'] for p in pools}
            db.many('INSERT INTO vm_pool(vcenter_id, moid, path, parent, kind, seen) VALUES(?,?,?,?,?,?) '
                    'ON CONFLICT(vcenter_id, moid) DO UPDATE SET path=excluded.path, parent=excluded.parent, '
                    'kind=excluded.kind, seen=excluded.seen',
                    [(vc['id'], p['moid'], p['path'], p['parent'], p['kind'], vu) for p in pools])
            db.x('DELETE FROM vm_pool WHERE vcenter_id=? AND seen<?', (vc['id'], vu))
        res = resolve(inv, parents, members, assigns, pool_parents)
        now = int(time.time())
        try:            # chemins des dossiers : vue globale par dossier du module Reprise (sans vCenter)
            fl = c.folders()
            db.many('INSERT INTO vm_folder(vcenter_id, moid, path, kind, seen) VALUES(?,?,?,?,?) '
                    'ON CONFLICT(vcenter_id, moid) DO UPDATE SET path=excluded.path, kind=excluded.kind, '
                    'seen=excluded.seen', [(vc['id'], f['moid'], f['path'], f['kind'], now) for f in fl] +
                    [(vc['id'], f['vm_folder'], f['path'], 'vmfolder', now) for f in fl if f.get('vm_folder')])
            db.x('DELETE FROM vm_folder WHERE vcenter_id=? AND seen<?', (vc['id'], now))
        except Exception as e:  # noqa: BLE001 - chemins des dossiers facultatifs : l'inventaire continue
            log(f'chemins des dossiers non relevés : {e}')
        seen = set()
        for vm in inv:
            sid, src = res.get(vm['moid'], (None, None))
            seen.add(vm['uuid'])
            db.x('INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, sla_source, guest_os, power, tools, host, folder, '
                 'pool, seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uuid) DO UPDATE SET moid=excluded.moid, '
                 'name=excluded.name, sla_id=excluded.sla_id, sla_source=excluded.sla_source, '
                 'guest_os=excluded.guest_os, power=excluded.power, tools=excluded.tools, host=excluded.host, '
                 'folder=excluded.folder, pool=excluded.pool, seen=excluded.seen',
                 (vm['uuid'], vc['id'], vm['moid'], vm['name'], sid, src, vm['guest_os'], vm['power'], vm['tools'],
                  vm['host'], vm['parent'], vm.get('pool'), now))
        try:            # versions vCenter / ESXi pour les retours de compatibilité (gardées localement)
            from . import retours
            retours.noter_vsphere(vc['id'], c)
        except Exception as e:  # noqa: BLE001 - facultatif : l'inventaire continue
            log(f'versions vCenter / ESXi non relevées : {e}')
        # étiquettes kastel-sla : l'étiquette de chaque VM suit son SLA effectif
        tagged = 0
        if db.get_setting('tag_sync', True):
            slas = {s['id']: s['name'] for s in db.q('SELECT id, name FROM sla')}
            want = {vm['moid']: slas.get(res.get(vm['moid'], (None,))[0]) for vm in inv}
            existing = c.sla_tags()
            cur_members = c.tagged_objects(list(existing)) if existing else {}
            current: dict[str, str] = {}
            for tid, vms in cur_members.items():
                for m in vms:
                    current[m] = existing[tid]
            tag_of: dict[str, str] = {}
            for moid, name in want.items():
                if current.get(moid) == name:
                    continue
                if moid in current:
                    tid = next(t for t, n in existing.items() if n == current[moid])
                    c.detach_tag(tid, moid)
                if name:
                    if name not in tag_of:
                        tag_of[name] = c.ensure_sla_tag(name)
                    c.attach_tag(tag_of[name], moid)
                    tagged += 1
        return {'vms': len(inv), 'protected': sum(1 for v in inv if v['moid'] in res), 'tags_changed': tagged}
    finally:
        c.close()
