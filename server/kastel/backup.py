"""Session de sauvegarde d'une VM vSphere : contrôle préalable et scripts invités (coherence.py), snapshot quiescé
par VMware Tools (VSS copie ou complète), niveau de cohérence réel relu dans le snapshot, CBT, lecture des zones
modifiées, point incrémental permanent (chaque point est complet), troncature des journaux SQL, index des
fichiers, rétention."""
from __future__ import annotations

import json
import os
import tempfile
import time

from pyVmomi import vim, vmodl

from repli import cbt  # noqa: E402 - bibliothèque commune (copie figée _vendor/repli)

from . import coherence, config, db, engine, hotadd, jobs, repos, vsphere

SNAP_PREFIX = 'kastel-'


def point_id_now() -> str:
    return time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())


def _tmpfile(data: str) -> str:
    os.makedirs(config.TRAVAIL, exist_ok=True)
    fd, p = tempfile.mkstemp(dir=config.TRAVAIL, prefix='.k-')
    with os.fdopen(fd, 'w') as f:
        f.write(data)
    return p


def last_point(vm_uuid: str, repo_id: str) -> dict | None:
    return db.one('SELECT * FROM point WHERE vm_uuid=? AND repository_id=? AND forgotten IS NULL '
                  'ORDER BY created DESC LIMIT 1', (vm_uuid, repo_id))


@jobs.register('sauvegarde')
def run_backup(ctx: jobs.Ctx) -> dict:
    vm_uuid = ctx.session['target']
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    if not row:
        raise RuntimeError('VM inconnue de kastel (inventaire)')
    sla = db.one('SELECT * FROM sla WHERE id=?', (ctx.params.get('sla_id') or row['sla_id'],))
    if not sla:
        raise RuntimeError('aucun SLA affecté à la VM')
    repo = repos.get(sla['repository_id'])
    repos.mount(repo)
    db.x('UPDATE vm SET last_attempt=? WHERE uuid=?', (int(time.time()), vm_uuid))
    c = vsphere.open_vc(row['vcenter_id'])
    snap = None
    tmp: list[str] = []
    attached: list[dict] = []
    appliance = None
    try:
        vm = c.vm_by_uuid(vm_uuid)
        appliance = hotadd.self_vm(c)
        ctx.log(f'VM {vm.name} ({vm._moId}) sur {vm.runtime.host.name}, SLA {sla["name"]}, dépôt {repo["name"]}')
        # snapshots laissés par une session interrompue
        for s in _walk_snaps(vm.snapshot.rootSnapshotList if vm.snapshot else []):
            if s.name.startswith(SNAP_PREFIX):
                ctx.log(f'snapshot résiduel {s.name} supprimé')
                c.remove_snapshot(s.snapshot)
        vm = c.vm_by_uuid(vm_uuid)
        if vm.snapshot:
            raise RuntimeError('la VM a des snapshots existants : en v0.1 kastel lit les disques sans VDDK et exige '
                               'une VM sans snapshot (supprimer ou consolider les snapshots)')
        if c.ensure_cbt(vm, ctx.log):
            vm = c.vm_by_uuid(vm_uuid)
        ctx.check()
        pid = point_id_now()
        gp = coherence.options(sla)
        from . import annuaire_dc
        ad_avant = annuaire_dc.avant_snapshot(ctx, c, vm, sla, vm_uuid)    # DC connu : contrôles AD (jamais bloquant)
        det, snap = _snapshot_coherent(ctx, c, vm, sla, gp, SNAP_PREFIX + pid, vm_uuid)
        consistency = det['level']
        cfg = c.vm_config(vm)
        disks = c.snapshot_disks(snap)
        parent = last_point(vm_uuid, repo['id'])
        pman = json.loads(parent['manifest']) if parent else None
        pdisks = {d['key']: d for d in (pman or {}).get('disks', [])}
        total = sum(d['capacity'] for d in disks) or 1
        done = 0
        out_disks = []
        stats = {'bytes_read': 0, 'bytes_stored': 0, 'chunks_new': 0, 'chunks_reused': 0, 'chunks_zero': 0}
        kind = 'incrémental' if parent else 'complet'
        for d in disks:
            ctx.check()
            prev = pdisks.get(d['key'])
            # changeId du point précédent utilisable seulement si le suivi n'a pas été réinitialisé entre-temps (même
            # UUID de suivi : bibliothèque repli ; réinitialisé par la réplique PCA après un retour sur la source)
            use_parent = bool(prev and prev['capacity'] == d['capacity'] and
                              cbt.changeid_suit(prev.get('change_id'), d['change_id']))
            cid = prev['change_id'] if use_parent else '*'
            try:
                areas = c.changed_areas(vm, snap, d['key'], d['capacity'], cid)
            except vmodl.MethodFault as e:
                if cid == '*':
                    raise RuntimeError(f'{d["label"]} : zones allouées illisibles ({e.msg})') from None
                ctx.log(f'{d["label"]} : CBT invalide depuis le point parent ({e.msg}) : lecture complète')
                db.alert('warning', 'sauvegarde', vm.name, f'CBT réinitialisé sur {d["label"]} : lecture complète')
                use_parent, cid = False, '*'
                areas = c.changed_areas(vm, snap, d['key'], d['capacity'], '*')
            changed = sum(a[1] for a in areas)
            ha = hotadd.attach(c, appliance, d, ctx.log)
            attached.append(ha)
            ctx.log(f'{d["label"]} : {d["capacity"] >> 30} Gio, {changed >> 20} Mio '
                    f'{"modifiés depuis le point " + parent["id"] if use_parent else "alloués"}')
            af = _tmpfile(json.dumps(areas))
            tmp.append(af)
            base = done

            def prog(p, o, base=base, cap=d['capacity']):
                ctx.progress((base + p * cap) / total * 0.9)
            args = ['backup-disk', '--vm', vm_uuid, '--point', pid, '--disk-key', str(d['key']),
                    '--capacity', str(d['capacity']), '--source', 'file:' + ha['device'], '--areas-file', af,
                    '--threads', '4']
            if use_parent:
                args += ['--parent', parent['id']]
            try:
                r = engine.run(repo, args, progress=prog, cancel=ctx.cancel)
            finally:
                hotadd.detach(c, appliance, ha, ctx.log)
                attached.remove(ha)
            for k in stats:
                stats[k] += int(r.get(k, 0))
            ctx.log(f'{d["label"]} : lus {int(r.get("bytes_read", 0)) >> 20} Mio, nouveaux blocs '
                    f'{r.get("chunks_new")}, repris {r.get("chunks_reused")}, nuls {r.get("chunks_zero")}, '
                    f'stockés {int(r.get("bytes_stored", 0)) >> 20} Mio en {r.get("seconds")} s')
            out_disks.append({'key': d['key'], 'label': d['label'], 'capacity': d['capacity'],
                              'change_id': d['change_id'], 'changed_bytes': changed, 'parent_used': use_parent})
            done += d['capacity']
        manifest = {'format': 'kastel-point', 'version': 1, 'point': pid, 'created': int(time.time()),
                    'kind': kind, 'parent': parent['id'] if parent else None, 'consistency': consistency,
                    'consistency_detail': det, 'vcenter': c.vc['host'], 'sla': sla['name'], 'vm': cfg, 'disks': out_disks, 'stats': stats}
        mf = _tmpfile(json.dumps(manifest))
        tmp.append(mf)
        engine.run(repo, ['point', 'commit', '--vm', vm_uuid, '--point', pid, '--manifest-file', mf])
        ctx.log(f'point {pid} enregistré dans le dépôt ({kind})')
        c.remove_snapshot(snap)
        snap = None
        ctx.log('snapshot supprimé')
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, parent, sla_id, consistency, '
             'bytes_read, bytes_stored, provisioned, session_id, manifest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
             (pid, vm_uuid, vm.name, repo['id'], manifest['created'], kind, manifest['parent'], sla['id'],
              consistency, stats['bytes_read'], stats['bytes_stored'], sum(d['capacity'] for d in disks), ctx.id,
              json.dumps(manifest)))
        db.x('UPDATE vm SET last_error=NULL WHERE uuid=?', (vm_uuid,))
        result = {'point': pid, 'kind': kind, 'consistency': consistency, 'consistency_detail': det, **stats}
        try:
            ad = annuaire_dc.apres_point(pid, vm_uuid, manifest['created'], det, ad_avant, vm.name)
        except Exception as e:  # noqa: BLE001 - le point de la VM reste acquis ; la raison est dite
            ad = {'usable': False, 'reasons': [f'contrôle AD du point impossible : {e}']}
        if ad:
            result['ad'] = ad
            ctx.log('point du contrôleur de domaine ' + ('utilisable pour l\'AD' if ad['usable'] else
                                                        'NON utilisable pour l\'AD : ' + '; '.join(ad['reasons'])))
        if gp['truncate_sql']:
            _truncate_sql(ctx, c, vm, sla, gp, det, pid, manifest, vm_uuid)
    except BaseException as e:
        db.x('UPDATE vm SET last_error=? WHERE uuid=?', (str(e)[:500], vm_uuid))
        raise
    finally:
        for ha in list(attached):
            try:
                hotadd.detach(c, appliance, ha, ctx.log)
            except Exception as e:  # noqa: BLE001 - signalé ; nettoyé au prochain démarrage
                ctx.log(f'détachement impossible : {e}')
        for p in tmp:
            if os.path.exists(p):
                os.unlink(p)
        if snap is not None:
            try:
                c.remove_snapshot(snap)
                ctx.log('snapshot supprimé (fin en erreur)')
            except Exception as e:  # noqa: BLE001 - signalé, nettoyé à la session suivante
                ctx.log(f'snapshot non supprimé : {e}')
        c.close()
    if sla['index_files']:
        from . import fileindex
        try:
            ctx.log('index des fichiers du point…')
            n = fileindex.index_point(pid, ctx)
            result['files'] = n
            ctx.log(f'{n} entrées indexées')
        except Exception as e:  # noqa: BLE001 - l'index manquant n'invalide pas le point
            ctx.log(f'index des fichiers impossible : {e}')
            db.alert('warning', 'index', row['name'], f'index des fichiers du point {pid} impossible : {e}')
    ctx.progress(0.97)
    from . import retention
    retention.apply_vm(vm_uuid, sla, ctx)
    return result


# ------------------------------------------------------------------------------------------ cohérence applicative
def _guest_step(ctx, c, vm, auth, windows: bool, body: str, gp: dict, label: str, det: dict,
                manque: str | None = None) -> bool:
    """Script pré ou post : True s'il a réussi. Échec : exception (réglage « fail ») ou alerte (« alert »)."""
    if auth is None:
        msg = f'{label} : ' + (manque or f'aucun compte invité {"Windows" if windows else "Linux"}')
        r = {'label': label, 'rc': None, 'timeout': False, 'seconds': 0, 'output': '', 'error': msg}
    else:
        ctx.log(f'{label} : lancé par VMware Tools (délai {gp["script_timeout_s"]} s)')
        try:
            r = coherence.run_guest_script(c, vm, auth, windows, body, gp['script_timeout_s'], label)
            msg = None if r['rc'] == 0 else (f'{label} : délai de {gp["script_timeout_s"]} s dépassé' if r['timeout']
                                            else f'{label} : code retour {r["rc"]}')
        except vim.fault.InvalidGuestLogin:
            msg = f'{label} : compte invité refusé par la VM'
            r = {'label': label, 'rc': None, 'timeout': False, 'seconds': 0, 'output': '', 'error': msg}
        except (vmodl.MethodFault, vsphere.VsphereError) as e:
            msg = f'{label} : {getattr(e, "msg", None) or e}'
            r = {'label': label, 'rc': None, 'timeout': False, 'seconds': 0, 'output': '', 'error': msg}
    det['scripts'].append(r)
    if r.get('output'):
        ctx.log(f'{label} : sortie : ' + r['output'].strip().replace('\r', '')[-1500:])
    if msg is None:
        ctx.log(f'{label} : réussi en {r["seconds"]} s (code 0)')
        return True
    if gp['script_failure'] == 'fail':
        raise RuntimeError(msg)
    ctx.log(msg + ' (alerte, la sauvegarde continue)')
    db.alert('warning', 'sauvegarde', vm.name, msg)
    return False


def _snapshot_coherent(ctx, c, vm, sla: dict, gp: dict, name: str, vm_uuid: str | None = None):
    """Contrôle préalable, script pré, snapshot (quiescé selon le SLA), script post, relecture du niveau obtenu.
    Renvoie (détail de cohérence, snapshot). Mode exigé non atteint : exception (le snapshot est supprimé)."""
    windows = coherence.is_windows(vm)
    on = vm.runtime.powerState == 'poweredOn'
    mode = gp['app_consistency']
    det = {'requested': mode, 'windows': windows, 'vss_type': gp['vss_type'] if windows else None,
           'quiesced': False, 'level': None, 'method': None, 'checks': [], 'writers': [], 'writers_failed': [],
           'scripts': [], 'manifest': None, 'backup_type_seen': None, 'applications': []}
    pre = gp['pre_script_windows' if windows else 'pre_script_linux'].strip()
    post = gp['post_script_windows' if windows else 'post_script_linux'].strip()
    # le compte n'est envoyé à la VM que pour ce dont la session a besoin (comptes_invites.py)
    from . import comptes_invites
    vm_uuid = vm_uuid or getattr(vm.config, 'instanceUuid', None)
    auth = coherence.guest_auth(c, vm, sla, windows, 'scripts', vm_uuid) if on and (pre or post) else None
    manque = None if auth else comptes_invites.absence(vm_uuid, windows, 'scripts')
    auth_vss = coherence.guest_auth(c, vm, sla, True, 'vss', vm_uuid) \
        if on and windows and mode != 'disabled' else None

    def problem(msg: str, check: str):
        det['checks'].append({'id': check, 'ok': False, 'message': msg})
        if mode == 'required':
            raise RuntimeError(f'cohérence applicative exigée : {msg}')
        ctx.log(msg)
        db.alert('warning', 'sauvegarde', vm.name, msg)

    # contrôle préalable
    if on and mode != 'disabled':
        t = coherence.tools_check(vm.guest.toolsVersionStatus2, vm.guest.toolsRunningStatus,
                                  int(vm.guest.toolsVersion or 0) if str(vm.guest.toolsVersion or '').isdigit() else 0,
                                  windows)
        if t['ok']:
            det['checks'].append({'id': 'tools', 'ok': True, 'message': t['message']})
        else:
            problem(t['message'], 'tools')
        if windows:
            extra = {o.key: o.value for o in vm.config.extraConfig or []}
            if coherence.enable_uuid(extra):
                det['checks'].append({'id': 'enable_uuid', 'ok': True, 'message': 'disk.EnableUUID = TRUE'})
            else:
                problem('disk.EnableUUID absent ou FALSE : VSS limité au système de fichiers (paramètre à poser '
                        'VM éteinte)', 'enable_uuid')
            if auth_vss is not None and vm.guest.toolsRunningStatus == 'guestToolsRunning':
                ws = _writers(ctx, c, vm, auth_vss)
                if ws is not None:
                    bad = [w for w in ws if w['failed']]
                    det['writers_before'] = [{k: w[k] for k in ('name', 'state', 'last_error')} for w in ws]
                    if bad:
                        problem('writers VSS en erreur avant le snapshot : ' + ', '.join(
                            f'{w["name"]} ({w["state"]} ; {w["last_error"]})' for w in bad), 'writers')
                    else:
                        det['checks'].append({'id': 'writers', 'ok': True,
                                              'message': f'{len(ws)} writers VSS stables'})
            else:
                det['checks'].append({'id': 'writers', 'ok': None,
                                      'message': 'état des writers VSS non contrôlé ('
                                      + comptes_invites.absence(vm_uuid, True, 'vss') + ')'})
    # script pré
    pre_ok = False
    if on and pre:
        pre_ok = _guest_step(ctx, c, vm, auth, windows, pre, gp, 'script pré', det, manque)
    quiesce = mode != 'disabled' and on and vm.guest.toolsRunningStatus == 'guestToolsRunning'
    snap = None
    try:
        try:
            snap = _take_snapshot(ctx, c, vm, name, quiesce, windows, gp)
        except vsphere.VsphereError as e:
            if not quiesce:
                raise
            if mode == 'required':
                raise RuntimeError(f'cohérence applicative exigée : snapshot avec quiescence refusé ({e})') from None
            ctx.log(f'snapshot avec quiescence refusé ({e}) : nouvel essai sans quiescence (cohérence brute)')
            db.alert('warning', 'sauvegarde', vm.name, f'quiescence VMware Tools impossible : {e}')
            det['checks'].append({'id': 'quiesce', 'ok': False, 'message': f'quiescence refusée : {e}'})
            snap = c.snapshot(vm, name, False)
            quiesce = False
    finally:
        if on and post and snap is None:
            _post_after_failure(ctx, c, vm, auth, windows, post, gp, det, manque)
    try:
        if on and post:
            _guest_step(ctx, c, vm, auth, windows, post, gp, 'script post', det, manque)
        tree = c.snapshot_tree(vm, snap)
        det['quiesced'] = bool(tree and tree.quiesced) if quiesce else False
        man = None
        if det['quiesced'] and windows and tree.backupManifest:
            path = vm.config.files.snapshotDirectory.rstrip('/') + '/' + tree.backupManifest.lstrip('/') \
                if not tree.backupManifest.startswith('[') else tree.backupManifest
            try:
                man = coherence.parse_manifest(c.datastore_get(vm, path))
                det['manifest'] = {'path': path, 'files': man['files'], 'app': man['app']}
                det['backup_type_seen'] = man['backup_type']
                det['writers'] = man['writers']
                det['sql_databases'] = coherence.sql_databases(man['writers'])
            except Exception as e:  # noqa: BLE001 - le niveau retombe sur « système de fichiers », signalé
                det['checks'].append({'id': 'manifest', 'ok': False, 'message': f'manifeste VSS illisible : {e}'})
                ctx.log(f'manifeste VSS {path} illisible : {e}')
        elif det['quiesced'] and windows:
            det['checks'].append({'id': 'manifest', 'ok': False, 'message': 'aucun manifeste VSS dans le snapshot'})
        det['level'], det['method'] = coherence.level(on, det['quiesced'], windows, man, pre_ok)
        det['applications'] = sorted({a for a in (coherence.application_of(w['name']) for w in det['writers']) if a})
        failed = [w['name'] for w in det['writers'] if not w['succeeded']]
        if windows and auth_vss is not None and det['quiesced']:
            ws = _writers(ctx, c, vm, auth_vss)
            if ws is not None:
                failed += [w['name'] for w in ws if w['failed'] and w['name'] not in failed]
        det['writers_failed'] = failed
        ctx.log(f'snapshot {name} créé : ' + coherence.summary(det))
        if failed:
            msg = 'writers VSS en échec pendant le snapshot : ' + ', '.join(failed)
            if mode == 'required':
                raise RuntimeError(f'cohérence applicative exigée : {msg}')
            ctx.log(msg)
            db.alert('warning', 'sauvegarde', vm.name, msg)
        if mode != 'disabled' and on and det['level'] != 'applicative':
            msg = f'cohérence {det["level"]} au lieu d\'applicative ({det["method"]})'
            if mode == 'required':
                raise RuntimeError(f'cohérence applicative exigée : {msg}')
            ctx.log(msg)
            db.alert('warning', 'sauvegarde', vm.name, msg)
        return det, snap
    except BaseException:
        try:
            c.remove_snapshot(snap)
            ctx.log('snapshot supprimé (cohérence insuffisante)')
        except Exception as e:  # noqa: BLE001 - signalé, nettoyé à la session suivante
            ctx.log(f'snapshot non supprimé : {e}')
        raise


def _post_after_failure(ctx, c, vm, auth, windows, post, gp, det, manque=None) -> bool:
    """Script post après un snapshot en échec : l'application est remise en service, l'erreur du snapshot prime."""
    try:
        return _guest_step(ctx, c, vm, auth, windows, post, gp, 'script post', det, manque)
    except RuntimeError as e:
        ctx.log(str(e))
        return False


def _take_snapshot(ctx, c, vm, name: str, quiesce: bool, windows: bool, gp: dict):
    if not quiesce:
        return c.snapshot(vm, name, False)
    ver = str(vm.guest.toolsVersion or '0')
    if (int(ver) if ver.isdigit() else 0) < coherence.TOOLS_EX and vm.guest.toolsVersionStatus2 != 'guestToolsUnmanaged':
        ctx.log('VMware Tools antérieur à 10.1.0 : quiescence sans réglage VSS (type copie par défaut)')
        return c.snapshot(vm, name, True)
    spec = coherence.quiesce_spec(gp, windows)
    return c.snapshot_ex(vm, name, spec)


def _writers(ctx, c, vm, auth) -> list[dict] | None:
    try:
        r = coherence.run_guest_script(c, vm, auth, True, coherence.VSS_WRITERS, 120, 'vssadmin')
    except Exception as e:  # noqa: BLE001 - contrôle d'appoint : signalé, la sauvegarde continue
        ctx.log(f'état des writers VSS illisible : {e}')
        return None
    ws = coherence.parse_vssadmin(r['output'])
    if r['rc'] != 0 or not ws:
        ctx.log(f'état des writers VSS illisible (code {r["rc"]})')
        return None
    return ws


def _truncate_sql(ctx, c, vm, sla, gp, det, pid, manifest, vm_uuid):
    """Troncature des journaux SQL Server après une sauvegarde réussie (point enregistré) ; résultat dans le point."""
    if not det.get('windows'):
        return
    res = {'done': False}
    if det['level'] != 'applicative' or 'SQL Server' not in det['applications']:
        res['skipped'] = 'writer SQL Server absent du snapshot : journaux non tronqués'
    elif (det.get('backup_type_seen') or gp['vss_type']) != 'full':
        res['skipped'] = f'sauvegarde VSS {det.get("backup_type_seen")} : journaux non tronqués'
    else:
        from . import comptes_invites
        auth = coherence.guest_auth(c, vm, sla, True, 'sql', vm_uuid)
        if auth is None:
            res['skipped'] = comptes_invites.absence(vm_uuid, True, 'sql') + ' : journaux SQL non tronqués'
        else:
            ctx.log('troncature des journaux SQL Server…')
            try:
                r = coherence.run_guest_script(c, vm, auth, True, coherence.SQL_TRUNCATE, 1800, 'troncature SQL')
                out = coherence.parse_sql_result(r['output'])
                res.update(out, done=r['rc'] == 0 and not out['errors'], rc=r['rc'])
            except Exception as e:  # noqa: BLE001 - signalé par alerte ; le point reste valide
                res['errors'] = [str(e)]
    det['sql_truncation'] = res
    if res.get('skipped'):
        ctx.log(res['skipped'])
        db.alert('warning', 'sauvegarde', vm.name, res['skipped'])
    else:
        for i in res.get('instances', []):
            for d in i.get('databases', []):
                ctx.log(f'SQL {i["instance"]}/{d["name"]} ({d["recovery"]}) : '
                        + ('journal tronqué' if d['truncated'] else 'non tronqué' + (f' ({d["error"]})' if d['error'] else ''))
                        + (f', journal actif {d["log_active_mb_before"]} Mo → {d.get("log_active_mb_after")} Mo'
                           if d.get('log_active_mb_before') is not None else '')
                        + f', journal utilisé {d.get("log_used_before")} % → {d.get("log_used_after")} %')
        if res.get('errors'):
            msg = 'troncature des journaux SQL en échec : ' + ' ; '.join(res['errors'])[:400]
            ctx.log(msg)
            db.alert('warning', 'sauvegarde', vm.name, msg)
    manifest['consistency_detail'] = det
    db.x('UPDATE point SET manifest=? WHERE id=? AND vm_uuid=?', (json.dumps(manifest), pid, vm_uuid))


def _walk_snaps(lst):
    for s in lst or []:
        yield s
        yield from _walk_snaps(s.childSnapshotList)


def submit_backup(vm_uuid: str, actor: str, reason: str = 'manuel') -> str:
    if vm_uuid.startswith('pve-'):          # invité Proxmox VE (0.4.0)
        from . import proxmox
        return proxmox.submit_backup(vm_uuid, actor, reason)
    row = db.one('SELECT * FROM vm WHERE uuid=?', (vm_uuid,))
    if not row:
        raise RuntimeError('VM inconnue')
    if vm_uuid.startswith('hv-'):
        from . import hyperv
        return hyperv.submit_backup(vm_uuid, actor, reason)
    a = jobs.active_for(vm_uuid)
    if a:
        return a['id']
    return jobs.submit('sauvegarde', vm_uuid, row['name'], actor, {'reason': reason})

