"""Restauration d'une VM complète depuis un point : descripteur OVF reconstruit par le moteur à partir du manifeste,
import (ResourcePool.ImportVApp), puis envoi de chaque disque en VMDK streamOptimized par le bail NFC, généré à la
volée depuis les blocs du dépôt. La VM restaurée reçoit de nouvelles adresses MAC, sauf restauration « à la place »
de l'originale."""
from __future__ import annotations

import json
import re
import time

from pyVmomi import vim

from . import db, engine, jobs, repos, vsphere

MAC_LINE = re.compile(r'\s*<rasd:Address>[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}</rasd:Address>\n')


def descriptor(repo: dict, point: dict, name: str, keep_mac: bool) -> str:
    r = engine.run(repo, ['ovf-descriptor', '--vm', point['vm_uuid'], '--point', point['id']])
    ovf = r.get('raw') if isinstance(r, dict) and 'raw' in r else r
    if not isinstance(ovf, str):
        raise RuntimeError('descripteur OVF du point illisible')
    if not keep_mac:
        ovf = MAC_LINE.sub('\n', ovf)
    esc = name.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    ovf = re.sub(r'<Name>[^<]*</Name>', f'<Name>{esc}</Name>', ovf, count=1)
    return ovf


def restore_vm(ctx: jobs.Ctx, point: dict, name: str, host_name: str | None, ds_name: str | None,
               network: str | None, power_on: bool, keep_mac: bool = False, folder_moid: str | None = None,
               connect_nics: bool = True, guest_control: bool = True, vcenter_id: str | None = None,
               network_map: dict[str, str] | None = None, pool_moid: str | None = None) -> dict:
    """Crée la VM « name » depuis le point ; renvoie {moid, name, host}. Utilisé par la restauration et le test.
    guest_control=False : l'invité ne peut pas reconnecter ses cartes (DC dont l'original existe encore).
    vcenter_id : vCenter cible (par défaut celui de la VM d'origine ; réplique PCA dans le vCenter du site B) ;
    network_map : réseau d'origine → réseau cible (sinon network, sinon le même nom) ; pool_moid : pool de
    ressources ou vApp cible."""
    repo = repos.get(point['repository_id'])
    repos.mount(repo)
    man = json.loads(point['manifest'])
    cfg = man['vm']
    vmrow = db.one('SELECT * FROM vm WHERE uuid=?', (point['vm_uuid'],))
    c = vsphere.open_vc(vcenter_id or (vmrow['vcenter_id'] if vmrow else None))
    try:
        if any(v.name == name for v in c.view(vim.VirtualMachine)):
            raise RuntimeError(f'une VM « {name} » existe déjà')
        host = next((h for h in c.view(vim.HostSystem) if h.name == (host_name or cfg.get('host'))), None)
        if not host:
            raise RuntimeError(f'hôte {host_name or cfg.get("host")} introuvable')
        if host.runtime.connectionState != 'connected':
            raise RuntimeError(f'hôte {host.name} non connecté')
        ds = next((d for d in host.datastore if d.name == (ds_name or cfg.get('datastore'))), None)
        if not ds:
            raise RuntimeError(f'datastore {ds_name or cfg.get("datastore")} absent de l\'hôte {host.name}')
        need = sum(d['capacity'] for d in cfg['disks'])
        if ds.summary.freeSpace < need * 0.2:
            raise RuntimeError(f'place insuffisante sur {ds.name}')
        dc = host.parent
        while not isinstance(dc, vim.Datacenter):
            dc = dc.parent
        folder = c.by_moid(vim.Folder, folder_moid) if folder_moid else dc.vmFolder
        ovf = descriptor(repo, point, name, keep_mac)
        nets = sorted(set(re.findall(r'<Network ovf:name="([^"]+)"', ovf)))
        mapping = {}
        for n in nets:
            target = (network_map or {}).get(n) or network or n
            mapping[n] = c.find_network(host, target)
        ctx.log(f'restauration de {cfg["name"]} (point {point["id"]}) vers « {name} » sur {host.name} / {ds.name}, '
                f'réseau {network or "d\'origine"}')
        pool = c.by_moid(vim.ResourcePool, pool_moid) if pool_moid else None
        lease, items = c.import_vm(ovf, name, host, ds, folder, mapping, ctx.log,
                                   annotation=f'Restaurée par kastel depuis le point {point["id"]} de {cfg["name"]}.',
                                   pool=pool)
        prog = [0.0]
        total = sum(d['capacity'] for d in cfg['disks']) or 1
        done = 0
        cree = None
        try:
            with c.lease_keepalive(lease, prog):
                cree = getattr(lease.info, 'entity', None)     # la VM créée par ce bail, jamais une homonyme
                # fichiers du descripteur : « <nom>-disk<clé du disque>.vmdk » (moteur, ovf::disk_file)
                for fi in items:
                    ctx.check()
                    du = next(d for d in lease.info.deviceUrl if d.importKey == fi.deviceId)
                    m = re.search(r'-disk(\d+)\.vmdk$', fi.path)
                    d = next((x for x in cfg['disks'] if m and str(x['key']) == m.group(1)), None)
                    if not d:
                        raise RuntimeError(f'disque du descripteur sans correspondance dans le point : {fi.path}')
                    url = du.url.replace('*', host.name)
                    hf = f'Cookie: {c.si._stub.cookie}\n'
                    base = done

                    def p(x, o, base=base, cap=d['capacity']):
                        prog[0] = (base + x * cap) / total
                        ctx.progress(prog[0] * 0.95)
                    from .backup import _tmpfile
                    hp = _tmpfile(hf)
                    try:
                        r = engine.run(repo, ['restore-disk', '--vm', point['vm_uuid'], '--point', point['id'],
                                              '--disk-key', str(d['key']), '--format', 'vmdk-stream',
                                              '--upload-url', url, '--method', 'POST', '--header-file', hp,
                                              '--insecure'], progress=p, cancel=ctx.cancel)
                    finally:
                        import os
                        os.unlink(hp)
                    ctx.log(f'{d["label"]} envoyé ({int(r.get("bytes_out", 0)) >> 20} Mio en flux VMDK, {r.get("seconds")} s)')
                    done += d['capacity']
            lease.HttpNfcLeaseComplete()
        except BaseException:
            try:
                lease.HttpNfcLeaseAbort()
            except Exception:  # noqa: BLE001 - bail déjà terminé
                pass
            raise
        vm = cree if cree is not None else next(v for v in c.view(vim.VirtualMachine) if v.name == name)
        spec = vim.vm.ConfigSpec(annotation=(cfg.get('annotation') or '') +
                                 f'\nRestaurée par kastel depuis le point {point["id"]} de {cfg["name"]}.')
        if cfg.get('cores_per_socket'):
            spec.numCoresPerSocket = cfg['cores_per_socket']
        if cfg.get('firmware') == 'efi' and cfg.get('secure_boot'):
            spec.bootOptions = vim.vm.BootOptions(efiSecureBootEnabled=True)
        nics = []
        for dev in vm.config.hardware.device:
            if isinstance(dev, vim.vm.device.VirtualEthernetCard):
                dev.connectable = vim.vm.device.VirtualDevice.ConnectInfo(startConnected=connect_nics,
                                                                           connected=False,
                                                                           allowGuestControl=guest_control)
                nics.append(vim.vm.device.VirtualDeviceSpec(operation='edit', device=dev))
        spec.deviceChange = nics
        c.wait(vm.ReconfigVM_Task(spec), 'réglages de la VM restaurée')
        if power_on:
            c.wait(vm.PowerOnVM_Task(), 'démarrage de la VM restaurée')
            ctx.log(f'{name} démarrée')
        return {'moid': vm._moId, 'name': name, 'host': host.name, 'datastore': ds.name}
    finally:
        c.close()


@jobs.register('restauration')
def run_restore(ctx: jobs.Ctx) -> dict:
    p = ctx.params
    point = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (p['point_id'],))
    if not point:
        raise RuntimeError('point inconnu')
    from . import annuaire_dc
    connect = p.get('connect_nics')
    source_allumee = False
    c = vsphere.open_vc((db.one('SELECT vcenter_id FROM vm WHERE uuid=?', (point['vm_uuid'],)) or {}).get('vcenter_id'))
    try:
        src = c.vm_by_uuid(point['vm_uuid'])
        present = True
        source_allumee = src.runtime.powerState == 'poweredOn'
    except vsphere.VsphereError:
        present = False
    finally:
        c.close()
    if connect is None:
        # VM d'origine toujours présente : cartes déconnectées au démarrage (pas de conflit d'adresse IP)
        connect = not present
        if not connect:
            ctx.log('VM d\'origine présente : cartes réseau de la VM restaurée déconnectées au démarrage')
    # contrôleur de domaine : jamais de restauration naïve (annuaire_dc.py, anti-retour USN)
    annuaire_dc.garde_restauration(point, bool(p.get('power_on')), bool(connect), source_allumee, present)
    dc_double = annuaire_dc.connu(point['vm_uuid']) is not None and present
    r = restore_vm(ctx, point, p['name'], p.get('host'), p.get('datastore'), p.get('network'),
                   bool(p.get('power_on')), keep_mac=bool(p.get('keep_mac')), folder_moid=p.get('folder'),
                   connect_nics=bool(connect), guest_control=not dc_double)
    if dc_double:
        ctx.log('contrôleur de domaine dont l\'original existe : cartes déconnectées, reconnexion par l\'invité '
                'interdite')
    db.audit(ctx.session['actor'], '-', 'vm.restaurer', point['vm_name'],
             {'point': point['id'], 'vers': r['name'], 'hote': r['host']})
    if p.get('power_on') and annuaire_dc.connu(point['vm_uuid']):
        r['ad_check_session'] = annuaire_dc.soumettre_controle(point['id'], r['moid'], ctx.session['actor'])
        ctx.log(f'contrôle anti-retour USN du DC restauré : session {r["ad_check_session"]}')
    return r


def submit(point_id: str, name: str, actor: str, host=None, datastore=None, network=None, power_on=False,
           keep_mac=False, connect_nics: bool | None = None) -> str:
    point = db.one('SELECT * FROM point WHERE id=? AND forgotten IS NULL', (point_id,))
    if not point:
        raise RuntimeError('point inconnu')
    from . import annuaire_dc
    if annuaire_dc.connu(point['vm_uuid']):
        # contrôleur de domaine connu, toute plate-forme : jamais de restauration naïve (anti-retour USN)
        ok, raisons = annuaire_dc.utilisable(point)
        if not ok:
            raise RuntimeError('restauration du contrôleur de domaine refusée : ' + '; '.join(raisons))
        if point['vm_uuid'].startswith(('pve-', 'hv-')):
            raise RuntimeError('restauration d\'un contrôleur de domaine : vSphere seulement dans cette version '
                               '(contrôles par les VMware Tools)')
    if point['vm_uuid'].startswith('pve-'):     # Proxmox VE : hôte = nœud, banque = stockage, réseau = pont
        from . import proxmox
        return proxmox.submit_restore(point_id, name, actor, node=host, storage=datastore, bridge=network,
                                      power_on=power_on, keep_mac=keep_mac, connect_nics=connect_nics)
    if not re.fullmatch(r'^[A-Za-z0-9 ._()-]{1,80}$', name or ''):
        raise RuntimeError('nom de VM invalide (80 caractères : lettres, chiffres, espace . _ - ( ))')
    if point['vm_uuid'].startswith('hv-'):
        # Hyper-V : hôte cible (agent ou nom d'hôte), dossier de destination, commutateur virtuel
        from . import hyperv
        return hyperv.submit_restore(point_id, name, actor, host, datastore, network, power_on, keep_mac,
                                     connect_nics)
    return jobs.submit('restauration', f'restauration:{name}', name, actor,
                       {'point_id': point_id, 'name': name, 'host': host, 'datastore': datastore,
                        'network': network, 'power_on': power_on, 'keep_mac': keep_mac, 'connect_nics': connect_nics,
                        'submitted': int(time.time())})
