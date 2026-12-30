"""Accès vSphere (pyVmomi + API REST vSphere Automation pour les étiquettes).

Lecture des disques sans VDDK : snapshot (avec quiescence VMware Tools), zones modifiées par
VirtualMachine.QueryChangedDiskAreas (CBT), puis lecture du disque gelé rattaché à l'appliance (hotadd.py).

Écriture (restauration) : import OVF (ResourcePool.ImportVApp) et envoi des disques au format VMDK streamOptimized
par le bail NFC (HttpNfcLease)."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
from contextlib import contextmanager

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim, vmodl

from . import db, tls


class VsphereError(RuntimeError):
    pass


class GuestTimeout(VsphereError, TimeoutError):
    """Commande invitée arrêtée : délai dépassé."""


# ---------------------------------------------------------------------------------------------- certificats
def fetch_thumbprint(host: str, port: int = 443) -> tuple[str, str]:
    """Empreinte SHA-256 (hex avec deux-points) et PEM du certificat présenté par host."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        der = t.getpeercert(binary_form=True)
    return fmt_fp(hashlib.sha256(der).hexdigest()), ssl.DER_cert_to_PEM_cert(der)


def fmt_fp(hexd: str) -> str:
    h = hexd.replace(':', '').upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def pem_thumbprint(pem: bytes | str) -> str:
    if isinstance(pem, (bytes, bytearray)):
        pem = bytes(pem).decode()
    der = ssl.PEM_cert_to_DER_cert(pem)
    return fmt_fp(hashlib.sha256(der).hexdigest())


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


class Reponse:
    """Réponse d'un appel HTTPS épinglé (statut, corps, texte, json)."""

    def __init__(self, status: int, content: bytes):
        self.status_code = status
        self.content = content

    @property
    def text(self) -> str:
        return self.content.decode('utf-8', 'replace')

    def json(self):
        return json.loads(self.content)


def connexion_epinglee(host: str, thumbprint: str, port: int = 443, timeout: int = 30):
    """Connexion HTTPS dont le certificat présenté est comparé à l'empreinte SHA-256 épinglée AVANT tout envoi
    (identifiants, cookie de session, données d'invité) : jamais de requête vers un certificat non épinglé."""
    if not thumbprint:
        raise VsphereError(f'aucune empreinte épinglée pour {host} : connexion refusée')
    c = http.client.HTTPSConnection(host, port, context=_ctx(), timeout=timeout)
    c.connect()
    der = c.sock.getpeercert(binary_form=True)
    if fmt_fp(hashlib.sha256(der).hexdigest()) != fmt_fp(thumbprint):
        c.close()
        raise VsphereError(f'certificat de {host} différent de l\'empreinte épinglée : connexion refusée')
    return c


def https_epingle(url: str, thumbprint: str, method: str = 'GET', body: bytes | None = None,
                  headers: dict | None = None, timeout: int = 30, limite: int | None = None) -> Reponse:
    """Requête HTTPS vers url, certificat vérifié par connexion_epinglee ; limite = taille maximale du corps lu."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != 'https' or not u.hostname:
        raise VsphereError(f'adresse refusée : {url[:80]}')
    c = connexion_epinglee(u.hostname, thumbprint, u.port or 443, timeout)
    try:
        c.request(method, (u.path or '/') + (f'?{u.query}' if u.query else ''), body=body, headers=headers or {})
        r = c.getresponse()
        if limite is None:
            data = r.read()
        else:
            buf = bytearray()
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                buf += b
                if len(buf) > limite:
                    raise VsphereError(f'{u.path} : réponse trop grosse')
            data = bytes(buf)
        return Reponse(r.status, data)
    finally:
        c.close()


def empreinte_hote(host_obj) -> str:
    """Empreinte SHA-256 du certificat d'un hôte ESXi, lue dans vCenter (HostSystem.config.certificate, PEM) :
    les transferts de fichiers d'invité vont directement à l'hôte."""
    pem = bytes(host_obj.config.certificate or b'')
    if not pem:
        raise VsphereError(f'certificat de l\'hôte {host_obj.name} absent de vCenter : transfert refusé')
    return pem_thumbprint(pem)


def check_pinned(host: str, expected: str):
    got, _ = fetch_thumbprint(host)
    if got != expected:
        raise VsphereError(f'certificat de {host} inattendu ({got}, épinglé {expected}) : connexion refusée')


# ---------------------------------------------------------------------------------------------- connexion
class Conn:
    """Connexion à un vCenter enregistré (compte de service de kastel)."""

    def __init__(self, vc: dict):
        self.vc = vc
        from . import scelles
        ligne = db.one('SELECT * FROM vcenter WHERE id=?', (vc['id'],))      # aucune : vCenter en cours d'enregistrement
        if ligne and not scelles.vcenter_conforme(ligne):
            raise VsphereError('vCenter modifié hors de kastel : connexion refusée')
        pwd = db.read_secret(f'vcenter-{vc["id"]}')
        if not pwd:
            raise VsphereError(f'mot de passe du vCenter {vc["host"]} absent')
        check_pinned(vc['host'], vc['thumbprint'])
        try:
            # empreinte contrôlée à chaque poignée de main par le contexte : pyVmomi 9 n'applique plus « thumbprint » quand le
            # contexte accepte tout certificat, et lit d'abord la liste des versions du serveur sans rien contrôler
            self.si = SmartConnect(host=vc['host'], user=vc['username'], pwd=pwd, sslContext=tls.contexte_epingle(vc['thumbprint']),
                                   thumbprint=vc['thumbprint'].replace(':', '').lower(), connectionPoolTimeout=60)
        except vim.fault.InvalidLogin:
            raise VsphereError(f'identifiants refusés par {vc["host"]}') from None
        except (OSError, vmodl.MethodFault) as e:
            raise VsphereError(f'vCenter {vc["host"]} injoignable : {e}') from None
        self.content = self.si.content
        self._pwd = pwd
        self._rest: str | None = None

    def close(self):
        try:
            Disconnect(self.si)
        except Exception:  # noqa: BLE001 - fermeture best effort d'une session déjà expirée
            pass
        if self._rest:
            try:
                https_epingle(f'https://{self.vc["host"]}/api/session', self.vc['thumbprint'], 'DELETE',
                              headers={'vmware-api-session-id': self._rest}, timeout=10)
            except (OSError, VsphereError):
                pass

    # ------------------------------------------------------------------------------------------ inventaire
    def view(self, typ, root=None):
        v = self.content.viewManager.CreateContainerView(root or self.content.rootFolder, [typ], True)
        try:
            return list(v.view)
        finally:
            v.Destroy()

    def by_moid(self, typ, moid: str):
        o = typ(moid, self.si._stub)
        try:
            o.name  # noqa: B018 - lève ManagedObjectNotFound si l'objet n'existe plus
        except vmodl.fault.ManagedObjectNotFound:
            raise VsphereError(f'objet {moid} introuvable dans vCenter') from None
        return o

    def vm_by_uuid(self, uuid: str):
        vm = self.content.searchIndex.FindByUuid(None, uuid, True, True)
        if not vm:
            raise VsphereError(f'VM {uuid} introuvable dans vCenter')
        return vm

    def inventory(self) -> list[dict]:
        """Toutes les VM (hors modèles) avec dossier parent, état, VMware Tools, hôte, chemin de dossiers."""
        pc = self.content.propertyCollector
        props = ['name', 'config.instanceUuid', 'config.template', 'config.guestId', 'runtime.powerState',
                 'guest.toolsRunningStatus', 'runtime.host', 'parent', 'config.hardware.memoryMB',
                 'config.hardware.numCPU', 'summary.storage.committed', 'guest.ipAddress', 'snapshot',
                 'config.changeTrackingEnabled', 'resourcePool']
        ospec = vmodl.query.PropertyCollector.ObjectSpec(
            obj=self.content.viewManager.CreateContainerView(self.content.rootFolder, [vim.VirtualMachine], True),
            skip=True, selectSet=[vmodl.query.PropertyCollector.TraversalSpec(
                name='t', path='view', skip=False, type=vim.view.ContainerView)])
        pspec = vmodl.query.PropertyCollector.PropertySpec(type=vim.VirtualMachine, pathSet=props)
        res = pc.RetrieveContents([vmodl.query.PropertyCollector.FilterSpec(objectSet=[ospec], propSet=[pspec])])
        out = []
        for o in res:
            p = {x.name: x.val for x in o.propSet}
            if p.get('config.template') or not p.get('config.instanceUuid'):
                continue
            host = p.get('runtime.host')
            out.append({'moid': o.obj._moId, 'name': p['name'], 'uuid': p['config.instanceUuid'],
                        'guest_os': p.get('config.guestId'), 'power': p.get('runtime.powerState'),
                        'tools': p.get('guest.toolsRunningStatus'), 'host': host.name if host else None,
                        'parent': p['parent']._moId if p.get('parent') else None,
                        'memory_mb': p.get('config.hardware.memoryMB'), 'cpu': p.get('config.hardware.numCPU'),
                        'committed': p.get('summary.storage.committed') or 0, 'ip': p.get('guest.ipAddress'),
                        'has_snapshots': bool(p.get('snapshot')), 'cbt': bool(p.get('config.changeTrackingEnabled')),
                        'pool': p['resourcePool']._moId if p.get('resourcePool') else None})
        return out

    def resource_pools(self) -> list[dict]:
        """Pools de ressources et vApp (objets auxquels un niveau peut être affecté), avec leur pool parent et leur
        chemin « centre/cluster/pool/sous-pool ». Le pool racine d'un cluster (« Resources ») a le chemin du
        cluster : l'affecter donne le niveau à toutes les VM du cluster qui ne sont dans aucun sous-pool affecté."""
        out = []
        for dc in self.view(vim.Datacenter):
            for cr in self.view(vim.ComputeResource, dc.hostFolder):
                root = cr.resourcePool
                if root is None:
                    continue
                base = f'{dc.name}/{cr.name}'
                out.append({'moid': root._moId, 'name': cr.name, 'path': base, 'parent': None, 'kind': 'cluster'})

                def walk(rp, path, depth=0):
                    if depth > 32:
                        return
                    for ch in list(rp.resourcePool or []):
                        p = f'{path}/{ch.name}'
                        out.append({'moid': ch._moId, 'name': ch.name, 'path': p, 'parent': rp._moId,
                                    'kind': 'vapp' if isinstance(ch, vim.VirtualApp) else 'pool'})
                        walk(ch, p, depth + 1)
                walk(root, base)
        return out

    def folders(self) -> list[dict]:
        """Dossiers de VM et centres de données (objets auxquels un SLA peut être affecté)."""
        out = []
        for dc in self.view(vim.Datacenter):
            out.append({'moid': dc._moId, 'name': dc.name, 'kind': 'datacenter', 'parent': None,
                        'path': dc.name, 'vm_folder': dc.vmFolder._moId})

            def walk(f, path):
                for ch in f.childEntity:
                    if isinstance(ch, vim.Folder):
                        p = f'{path}/{ch.name}'
                        out.append({'moid': ch._moId, 'name': ch.name, 'kind': 'folder', 'parent': f._moId,
                                    'path': p})
                        walk(ch, p)
            walk(dc.vmFolder, dc.name)
        return out

    def ancestors(self, moid_parent: str | None, parents: dict[str, str | None]) -> list[str]:
        out = []
        while moid_parent:
            out.append(moid_parent)
            moid_parent = parents.get(moid_parent)
        return out

    def parent_map(self) -> dict[str, str | None]:
        """moid → parent pour dossiers, centres de données, clusters, hôtes (résolution d'héritage des SLA)."""
        m: dict[str, str | None] = {}
        for typ in (vim.Folder, vim.Datacenter, vim.ClusterComputeResource, vim.ComputeResource, vim.HostSystem):
            for o in self.view(typ):
                try:
                    m[o._moId] = o.parent._moId if o.parent else None
                except vmodl.fault.ManagedObjectNotFound:
                    continue
        # le dossier racine des VM d'un centre de données a pour parent le centre de données
        return m

    # ------------------------------------------------------------------------------------------ REST (étiquettes)
    def rest(self, method: str, path: str, **kw):
        base = f'https://{self.vc["host"]}'
        if not self._rest:
            jeton = base64.b64encode(f'{self.vc["username"]}:{self._pwd}'.encode()).decode()
            r = https_epingle(base + '/api/session', self.vc['thumbprint'], 'POST',
                              headers={'Authorization': f'Basic {jeton}'}, timeout=20)
            if r.status_code not in (200, 201):
                raise VsphereError(f'session REST refusée ({r.status_code})')
            self._rest = r.json()
        h = {'vmware-api-session-id': self._rest}
        body = None
        if 'json' in kw:
            body = json.dumps(kw.pop('json')).encode()
            h['Content-Type'] = 'application/json'
        if kw:
            raise VsphereError(f'paramètre REST non pris en charge : {sorted(kw)}')
        r = https_epingle(base + path, self.vc['thumbprint'], method, body=body, headers=h, timeout=30)
        if r.status_code >= 400:
            raise VsphereError(f'API REST {path} : {r.status_code} {r.text[:200]}')
        return r.json() if r.content else None

    def tags(self) -> list[dict]:
        cats = {}
        for cid in self.rest('GET', '/api/cis/tagging/category') or []:
            c = self.rest('GET', f'/api/cis/tagging/category/{cid}')
            cats[cid] = c['name']
        out = []
        for tid in self.rest('GET', '/api/cis/tagging/tag') or []:
            t = self.rest('GET', f'/api/cis/tagging/tag/{tid}')
            out.append({'id': tid, 'name': t['name'], 'category': cats.get(t['category_id'], '?'),
                        'category_id': t['category_id']})
        return out

    def tagged_objects(self, tag_ids: list[str]) -> dict[str, list[str]]:
        if not tag_ids:
            return {}
        r = self.rest('POST', '/api/cis/tagging/tag-association?action=list-attached-objects-on-tags',
                      json={'tag_ids': tag_ids}) or []
        return {x['tag_id']: [o['id'] for o in x['object_ids'] if o['type'] == 'VirtualMachine'] for x in r}

    def ensure_sla_tag(self, sla_name: str) -> str:
        """Catégorie « kastel-sla » (une étiquette par VM) et étiquette du nom du SLA : renvoie l'id de l'étiquette."""
        cat = next((c for c in (self.rest('GET', f'/api/cis/tagging/category/{cid}')
                                for cid in self.rest('GET', '/api/cis/tagging/category') or [])
                    if c['name'] == 'kastel-sla'), None)
        if not cat:
            cid = self.rest('POST', '/api/cis/tagging/category', json={
                'name': 'kastel-sla', 'description': 'SLA de sauvegarde kastel (géré par kastel)',
                'cardinality': 'SINGLE', 'associable_types': ['VirtualMachine']})
        else:
            cid = cat['id']
        for tid in self.rest('POST', '/api/cis/tagging/tag?action=list-tags-for-category',
                             json={'category_id': cid}) or []:
            t = self.rest('GET', f'/api/cis/tagging/tag/{tid}')
            if t['name'] == sla_name:
                return tid
        return self.rest('POST', '/api/cis/tagging/tag', json={
            'name': sla_name, 'description': f'Protégé par le SLA kastel « {sla_name} »', 'category_id': cid})

    def sla_tags(self) -> dict[str, str]:
        """id d'étiquette → nom, pour la catégorie kastel-sla."""
        for cid in self.rest('GET', '/api/cis/tagging/category') or []:
            if self.rest('GET', f'/api/cis/tagging/category/{cid}')['name'] == 'kastel-sla':
                return {tid: self.rest('GET', f'/api/cis/tagging/tag/{tid}')['name'] for tid in
                        self.rest('POST', '/api/cis/tagging/tag?action=list-tags-for-category',
                                  json={'category_id': cid}) or []}
        return {}

    def attach_tag(self, tag_id: str, vm_moid: str):
        self.rest('POST', f'/api/cis/tagging/tag-association/{tag_id}?action=attach',
                  json={'object_id': {'type': 'VirtualMachine', 'id': vm_moid}})

    def detach_tag(self, tag_id: str, vm_moid: str):
        self.rest('POST', f'/api/cis/tagging/tag-association/{tag_id}?action=detach',
                  json={'object_id': {'type': 'VirtualMachine', 'id': vm_moid}})

    # ------------------------------------------------------------------------------------------ tâches
    def wait(self, task, what: str, timeout: int = 3600, progress=None):
        t0 = time.time()
        while task.info.state in (vim.TaskInfo.State.running, vim.TaskInfo.State.queued):
            if time.time() - t0 > timeout:
                raise VsphereError(f'{what} : délai dépassé')
            if progress and task.info.progress is not None:
                progress(task.info.progress / 100)
            time.sleep(1)
        if task.info.state != vim.TaskInfo.State.success:
            err = task.info.error
            raise VsphereError(f'{what} : {err.msg if err else task.info.state}')
        return task.info.result

    # ------------------------------------------------------------------------------------------ sauvegarde
    def ensure_cbt(self, vm, log) -> bool:
        """Active le suivi des blocs modifiés ; renvoie True s'il vient d'être activé (cycle snapshot ensuite)."""
        if vm.config.changeTrackingEnabled:
            return False
        self.wait(vm.ReconfigVM_Task(vim.vm.ConfigSpec(changeTrackingEnabled=True)), 'activation du CBT')
        log('suivi des blocs modifiés (CBT) activé')
        if vm.runtime.powerState == 'poweredOn':
            # le CBT ne prend effet qu'au prochain « stun » de la VM : un snapshot créé puis supprimé
            s = self.wait(vm.CreateSnapshot_Task(name='kastel-cbt', description='activation du CBT', memory=False,
                                                 quiesce=False), 'snapshot d\'activation du CBT')
            self.wait(s.RemoveSnapshot_Task(removeChildren=False), 'suppression du snapshot d\'activation')
        return True

    def snapshot(self, vm, name: str, quiesce: bool):
        return self.wait(vm.CreateSnapshot_Task(name=name, description='point de sauvegarde kastel', memory=False,
                                                quiesce=quiesce), 'snapshot', timeout=1800)

    def remove_snapshot(self, snap):
        self.wait(snap.RemoveSnapshot_Task(removeChildren=False, consolidate=True), 'suppression du snapshot',
                  timeout=3600)

    def snapshot_disks(self, snap) -> list[dict]:
        out = []
        for d in snap.config.hardware.device:
            if isinstance(d, vim.vm.device.VirtualDisk):
                b = d.backing
                if not isinstance(b, (vim.vm.device.VirtualDisk.FlatVer2BackingInfo,
                                      vim.vm.device.VirtualDisk.SeSparseBackingInfo,
                                      vim.vm.device.VirtualDisk.SparseVer2BackingInfo)):
                    raise VsphereError(f'{d.deviceInfo.label} : type de disque non pris en charge '
                                       f'({type(b).__name__} ; RDM et disques indépendants exclus)')
                if getattr(b, 'diskMode', 'persistent') not in ('persistent',):
                    raise VsphereError(f'{d.deviceInfo.label} : disque indépendant ({b.diskMode}), non sauvegardé')
                out.append({'key': d.key, 'label': d.deviceInfo.label, 'capacity': d.capacityInBytes,
                            'file': b.fileName, 'datastore': b.datastore, 'change_id': getattr(b, 'changeId', None),
                            'controller_key': d.controllerKey, 'unit': d.unitNumber,
                            'thin': bool(getattr(b, 'thinProvisioned', False)), 'uuid': getattr(b, 'uuid', None),
                            'parent': b.parent.fileName if getattr(b, 'parent', None) else None})
        return out

    def changed_areas(self, vm, snap, disk_key: int, capacity: int, change_id: str) -> list[list[int]]:
        """Zones modifiées depuis change_id (« * » : zones allouées du disque)."""
        out: list[list[int]] = []
        off = 0
        while off < capacity:
            info = vm.QueryChangedDiskAreas(snapshot=snap, deviceKey=disk_key, startOffset=off, changeId=change_id)
            for a in info.changedArea or []:
                if out and out[-1][0] + out[-1][1] == a.start:
                    out[-1][1] += a.length
                else:
                    out.append([a.start, a.length])
            nxt = info.startOffset + info.length
            if nxt <= off:
                break
            off = nxt
        return out

    # ------------------------------------------------------------------------------------------ configuration
    def vm_config(self, vm) -> dict:
        """Description de la VM pour le manifeste du point (reconstruction OVF à la restauration)."""
        c = vm.config
        ctrls = {}
        for d in c.hardware.device:
            if isinstance(d, vim.vm.device.ParaVirtualSCSIController):
                ctrls[d.key] = ('pvscsi', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualLsiLogicSASController):
                ctrls[d.key] = ('lsilogicsas', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualLsiLogicController):
                ctrls[d.key] = ('lsilogic', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualBusLogicController):
                ctrls[d.key] = ('buslogic', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualAHCIController):
                ctrls[d.key] = ('sata', d.busNumber)
            elif isinstance(d, vim.vm.device.VirtualNVMEController):
                ctrls[d.key] = ('nvme', d.busNumber)
        disks, nics = [], []
        for d in c.hardware.device:
            if isinstance(d, vim.vm.device.VirtualDisk):
                kind, bus = ctrls.get(d.controllerKey, ('pvscsi', 0))
                disks.append({'key': d.key, 'label': d.deviceInfo.label, 'capacity': d.capacityInBytes,
                              'controller': kind, 'bus': bus, 'unit': d.unitNumber,
                              'thin': bool(getattr(d.backing, 'thinProvisioned', False))})
            elif isinstance(d, vim.vm.device.VirtualEthernetCard):
                typ = {vim.vm.device.VirtualVmxnet3: 'vmxnet3', vim.vm.device.VirtualE1000e: 'e1000e',
                       vim.vm.device.VirtualE1000: 'e1000'}.get(type(d), 'vmxnet3')
                net = getattr(d.backing, 'deviceName', None)
                port = getattr(d.backing, 'port', None)
                if port is not None:
                    try:
                        pg = next((n for n in vm.network if isinstance(n, vim.dvs.DistributedVirtualPortgroup)
                                   and n.key == port.portgroupKey), None)
                        net = pg.name if pg else net
                    except vmodl.fault.ManagedObjectNotFound:
                        pass
                nics.append({'label': d.deviceInfo.label, 'type': typ, 'network': net or '', 'mac': d.macAddress})
        return {'name': vm.name, 'uuid': c.instanceUuid, 'bios_uuid': c.uuid, 'guest_id': c.guestId,
                'guest_full_name': c.guestFullName, 'num_cpu': c.hardware.numCPU,
                'cores_per_socket': c.hardware.numCoresPerSocket, 'memory_mb': c.hardware.memoryMB,
                'firmware': c.firmware, 'secure_boot': bool(getattr(c.bootOptions, 'efiSecureBootEnabled', False)),
                'hw_version': c.version, 'disks': disks, 'nics': nics,
                'annotation': c.annotation or '', 'moid': vm._moId,
                'host': vm.runtime.host.name if vm.runtime.host else None,
                'datastore': vm.datastore[0].name if vm.datastore else None,
                'folder': vm.parent._moId if vm.parent else None}

    # ------------------------------------------------------------------------------------------ restauration
    def find_network(self, host, name: str):
        for n in host.network:
            if n.name == name:
                return n
        raise VsphereError(f'réseau « {name} » absent de l\'hôte {host.name}')

    def import_vm(self, ovf: str, name: str, host, ds, folder, networks: dict[str, object], log,
                  annotation: str = '', pool=None):
        """Crée la VM vide depuis le descripteur OVF ; renvoie (bail, fileItems). L'annotation est posée dès la
        création (une VM laissée par un import interrompu reste reconnaissable). pool : pool de ressources (ou vApp)
        cible, sinon le pool racine de l'hôte ou du cluster."""
        pool = pool if pool is not None else host.parent.resourcePool
        cisp = vim.OvfManager.CreateImportSpecParams(
            entityName=name, diskProvisioning='thin',
            networkMapping=[vim.OvfManager.NetworkMapping(name=k, network=v) for k, v in networks.items()])
        spec = self.content.ovfManager.CreateImportSpec(ovfDescriptor=ovf, resourcePool=pool, datastore=ds,
                                                        cisp=cisp)
        if spec.error:
            raise VsphereError('OVF refusé : ' + '; '.join(e.msg for e in spec.error))
        for w in spec.warning or []:
            log(f'avertissement OVF : {w.msg}')
        if annotation and isinstance(spec.importSpec, vim.ImportSpec) and getattr(spec.importSpec, 'configSpec', None):
            spec.importSpec.configSpec.annotation = annotation
        lease = pool.ImportVApp(spec=spec.importSpec, folder=folder, host=host)
        t0 = time.time()
        while lease.state == vim.HttpNfcLease.State.initializing:
            if time.time() - t0 > 300:
                raise VsphereError('bail NFC : délai d\'initialisation dépassé')
            time.sleep(1)
        if lease.state != vim.HttpNfcLease.State.ready:
            raise VsphereError(f'bail NFC : {lease.error.msg if lease.error else lease.state}')
        return lease, spec.fileItem

    @contextmanager
    def lease_keepalive(self, lease, progress_ref: list):
        """Le bail NFC expire sans HttpNfcLeaseProgress régulier (5 min) : fil de maintien."""
        stop = threading.Event()

        def run():
            while not stop.wait(20):
                try:
                    lease.HttpNfcLeaseProgress(int(min(99, max(0, progress_ref[0] * 100))))
                except Exception:  # noqa: BLE001 - le bail peut s'être terminé entre-temps
                    return
        th = threading.Thread(target=run, daemon=True)
        th.start()
        try:
            yield
        finally:
            stop.set()

    # ------------------------------------------------------------------------------------------ invité
    def guest_auth(self, user: str, password: str):
        return vim.vm.guest.NamePasswordAuthentication(username=user, password=password, interactiveSession=False)

    def validate_guest_credentials(self, vm, auth):
        """Compte vérifié par les VMware Tools de la VM, sans rien lancer (lève InvalidGuestLogin s'il est refusé)."""
        self.content.guestOperationsManager.authManager.ValidateCredentialsInGuest(vm, auth)

    def guest_upload(self, vm, auth, path: str, data: bytes, overwrite: bool = True):
        fm = self.content.guestOperationsManager.fileManager
        url = fm.InitiateFileTransferToGuest(vm, auth, path, vim.vm.guest.FileManager.FileAttributes(),
                                             len(data), overwrite)
        hote = vm.runtime.host
        url = url.replace('://*', f'://{hote.name}')
        r = https_epingle(url, empreinte_hote(hote), 'PUT', body=data,
                          headers={'Content-Length': str(len(data))}, timeout=600)
        if r.status_code not in (200, 201):
            raise VsphereError(f'envoi vers l\'invité refusé ({r.status_code})')

    def guest_download(self, vm, auth, path: str) -> bytes:
        fm = self.content.guestOperationsManager.fileManager
        info = fm.InitiateFileTransferFromGuest(vm, auth, path)
        hote = vm.runtime.host
        url = info.url.replace('://*', f'://{hote.name}')
        r = https_epingle(url, empreinte_hote(hote), timeout=600, limite=256 << 20)
        if r.status_code != 200:
            raise VsphereError(f'lecture depuis l\'invité refusée ({r.status_code})')
        return r.content

    def guest_run(self, vm, auth, program: str, args: str, timeout: int = 600, kill_on_timeout: bool = False) -> int:
        pm = self.content.guestOperationsManager.processManager
        pid = pm.StartProgramInGuest(vm, auth, vim.vm.guest.ProcessManager.ProgramSpec(programPath=program,
                                                                                      arguments=args))
        t0 = time.time()
        while time.time() - t0 < timeout:
            p = pm.ListProcessesInGuest(vm, auth, [pid])
            if p and p[0].endTime:
                return p[0].exitCode
            time.sleep(1)
        if kill_on_timeout:
            try:
                pm.TerminateProcessInGuest(vm, auth, pid)
            except vmodl.MethodFault:
                pass
        raise GuestTimeout(f'commande invitée {program} : délai dépassé')

    def guest_delete(self, vm, auth, path: str):
        self.content.guestOperationsManager.fileManager.DeleteFileInGuest(vm, auth, path)

    # ------------------------------------------------------------------------------------------ cohérence
    def snapshot_ex(self, vm, name: str, spec):
        """Snapshot quiescé avec réglages (CreateSnapshotEx_Task, vSphere 6.5 et VMware Tools 10.1.0 ou plus) :
        spec = vim.vm.WindowsQuiesceSpec (type et contexte VSS, délai) ou vim.vm.GuestQuiesceSpec (délai)."""
        return self.wait(vm.CreateSnapshotEx_Task(name=name, description='point de sauvegarde kastel', memory=False,
                                                  quiesceSpec=spec), 'snapshot', timeout=1800 + 60 * (spec.timeout or 0))

    @staticmethod
    def snapshot_tree(vm, snap):
        """Entrée de l'arbre des snapshots (quiesced, backupManifest) du snapshot snap."""
        def walk(lst):
            for t in lst or []:
                if t.snapshot._moId == snap._moId:
                    return t
                r = walk(t.childSnapshotList)
                if r:
                    return r
        return walk(vm.snapshot.rootSnapshotList if vm.snapshot else [])

    @staticmethod
    def datacenter_of(obj):
        p = obj.parent
        while p is not None and not isinstance(p, vim.Datacenter):
            p = p.parent
        return p

    def datastore_get(self, vm, ds_path: str, limit: int = 64 << 20) -> bytes:
        """Fichier « [datastore] chemin » lu par l'accès HTTPS aux datastores de vCenter (/folder, session SOAP)."""
        m = re.match(r'^\[([^\]]+)\]\s*(.+)$', ds_path)
        if not m:
            raise VsphereError(f'chemin de datastore invalide : {ds_path}')
        dc = self.datacenter_of(vm)
        url = (f'https://{self.vc["host"]}/folder/{urllib.parse.quote(m.group(2))}?'
               + urllib.parse.urlencode({'dcPath': dc.name if dc else 'ha-datacenter', 'dsName': m.group(1)}))
        cookie = self.si._stub.cookie.split(';')[0]
        r = https_epingle(url, self.vc['thumbprint'], headers={'Cookie': cookie}, timeout=120, limite=limit)
        if r.status_code != 200:
            raise VsphereError(f'lecture de {ds_path} refusée ({r.status_code})')
        return r.content


def open_vc(vc_id: str | None = None) -> Conn:
    vc = db.one('SELECT * FROM vcenter WHERE id=?', (vc_id,)) if vc_id else db.one('SELECT * FROM vcenter LIMIT 1')
    if not vc:
        raise VsphereError('aucun vCenter enregistré')
    return Conn(vc)


def b64(s: bytes) -> str:
    return base64.b64encode(s).decode()


def dumps(o) -> str:
    return json.dumps(o, ensure_ascii=False, default=str)
