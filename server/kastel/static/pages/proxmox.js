/* kastel — Proxmox VE (0.4.0) : clusters (jeton API, empreinte du certificat lue puis épinglée), nœuds (clé d'hôte
   SSH lue, confirmée puis épinglée ; clé publique de l'appliance à poser sur les nœuds), affectation des SLA (invité,
   étiquette, pool), restauration d'une VM ou d'un conteneur (nœud, stockage, pont) et des fichiers d'un conteneur. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const isPve = (p) => p && typeof p.type === 'string' && p.type.startsWith('pve-');
  K.isPvePoint = isPve;

  /* ------------------------------------------------------------------ restauration d'un invité */
  K.restorePve = async function (p) {
    const ct = p.type === 'pve-ct';
    const vm = await K.get('/api/v1/vms/' + enc(p.vm_uuid)).catch(() => null);
    const cid = vm && vm.vcenter_id;
    if (!cid) { K.toast('Cluster Proxmox VE de ce point inconnu (inventaire).', 'error'); return; }
    const tg = await K.get('/api/v1/proxmox/clusters/' + enc(cid) + '/targets');
    const want = ct ? 'rootdir' : 'images';
    const name = K.input({ value: (p.vm_name || 'invite').replace(/[^A-Za-z0-9.-]/g, '-') + '-restaure', maxlength: 63 });
    const node = K.select([['', K.t('Nœud d\'origine') + (p.vm.host ? ' (' + p.vm.host + ')' : '')]].concat(tg.nodes.map((n) => [n, n])), '');
    const st = K.select([], '');
    const br = K.select([], '');
    const fill = () => {
      const n = node.value || p.vm.host || tg.nodes[0];
      K.clear(st).append(h('option', { value: '' }, K.t('Stockage d\'origine') + (p.vm.datastore ? ' (' + p.vm.datastore + ')' : '')),
        ...((tg.storages[n] || []).filter((s) => (s.content || '').split(',').includes(want))
          .map((s) => h('option', { value: s.storage }, s.storage + ' · ' + s.type + (s.avail ? ' · ' + K.bytes(s.avail) + ' ' + K.t('libres') : '')))));
      K.clear(br).append(h('option', { value: '' }, K.t('Ponts d\'origine')),
        ...(tg.bridges[n] || []).map((b) => h('option', { value: b.iface }, b.iface + (b.cidr ? ' · ' + b.cidr : '') + (b.ports ? '' : ' · ' + K.t('sans port physique')))));
    };
    node.addEventListener('change', fill); fill();
    const pw = K.check(ct ? 'Démarrer le conteneur après la restauration' : 'Démarrer la VM après la restauration', false);
    const mac = K.check('Garder les adresses MAC d\'origine', false, {}, 'Seulement si l\'invité d\'origine n\'existe plus (sinon conflit d\'adresse).');
    const disks = (p.disks || []).reduce((a, d) => a + (d.capacity || 0), 0);
    K.modal(ct ? 'Restaurer le conteneur' : 'Restaurer la VM', h('div', { class: 'form' },
      K.summary([['Point', p.id], [ct ? 'Conteneur' : 'VM', p.vm_name], ['Créé le', K.date(p.created)],
        ct ? ['Fichiers', String((p.stats && p.stats.files) || p.files || '—')] : ['Disques', K.plural((p.disks || []).length, 'disque') + ' · ' + K.bytes(disks)],
        ['Cohérence', K.consist(p.consistency)], ['Vérification', K.verifState(p.verified)]]),
      K.field(ct ? 'Nom d\'hôte du nouveau conteneur' : 'Nom de la nouvelle VM', name, 'Nouveau numéro d\'invité attribué par Proxmox VE ; l\'invité d\'origine n\'est jamais écrasé.'),
      h('div', { class: 'form-grid' }, K.field('Nœud', node), K.field('Stockage', st), K.field('Pont des cartes', br)),
      K.note('Invité d\'origine présent : les cartes de l\'invité restauré sont créées coupées (link_down), à rebrancher dans Proxmox VE.', 'info'),
      pw.el, mac.el), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        const r = await K.post('/api/v1/points/' + enc(p.id) + '/restore', { name: name.value.trim(), host: node.value || null, datastore: st.value || null,
          network: br.value || null, power_on: pw.input.checked, keep_mac: mac.input.checked });
        K.watchSession(r.session, K.t('Restauration de {n}', { n: name.value.trim() }), { icon: 'rotate-ccw' });
      } }], { wide: true, icon: 'rotate-ccw', tone: 'restore' });
  };

  /* ------------------------------------------------------------------ fichiers d'un point de conteneur */
  K.ctFilesRestore = async function (p, paths, after) {
    const vms = await K.get('/api/v1/vms');
    const cts = vms.filter((v) => v.uuid.startsWith('pve-') && (v.moid || '').startsWith('lxc/'));
    const target = K.select(cts.map((v) => [v.uuid, v.name + (v.uuid === p.vm_uuid ? ' (' + K.t('d\'origine') + ')' : '')]), p.vm_uuid);
    const dest = K.input({ value: '/', spellcheck: 'false' });
    const mode = K.select([['garder', K.t('garder l’existant (copie renommée)')], ['ecraser', K.t('écraser')], ['ignorer', K.t('ignorer les fichiers présents')]], 'garder');
    const ra = K.reauthField();
    const sensible = h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field);
    const maj = () => { sensible.hidden = !(mode.value === 'ecraser' || !paths.length) || !(K.me && (K.me.source === 'local' || K.me.source === 'ad')); };
    mode.addEventListener('change', maj); maj();
    K.modal(paths.length ? 'Restaurer des fichiers dans un conteneur' : 'Restaurer tous les fichiers dans un conteneur', h('div', { class: 'form' },
      K.summary([['Point', p.id], ['Conteneur', p.vm_name], ['Créé le', K.date(p.created)],
        ['Éléments', paths.length ? paths.slice(0, 6).join(', ') + (paths.length > 6 ? ' +' + (paths.length - 6) : '') : K.t('tout le conteneur')]]),
      K.field('Conteneur cible (en marche)', target), K.field('Dossier de destination', dest, 'Chemin absolu dans le conteneur ; « / » : emplacement d\'origine.'),
      K.field('Fichiers déjà présents', mode),
      K.note('Archive envoyée sur le nœud par SSH puis dans le conteneur (pct push) et extraite par pct exec : droits, propriétaires et dates conservés.', 'info'), sensible), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        const r = await K.post('/api/v1/proxmox/points/' + enc(p.id) + '/files', { paths, target: target.value || null, destination: dest.value.trim() || '/',
          mode: mode.value, totp: sensible.hidden ? null : (K.me.totp === false ? ra.inp.value : ra.inp.value.trim()) });
        K.watchSession(r.session, K.t('Restauration de fichiers de {n}', { n: p.vm_name }), { icon: 'rotate-ccw', onDone: after });
      } }], { wide: true, icon: 'rotate-ccw', tone: 'restore' });
  };

  K.pvePointActions = function (p, after) {
    if (!K.can('operator')) return [];
    const ct = p.type === 'pve-ct';
    return [
      K.btn(ct ? 'Restaurer le conteneur…' : 'Restaurer la VM…', () => K.restorePve(p), 'btn-sm', {}, 'rotate-ccw'),
      ct ? h('a', { class: 'btn btn-sm', href: '#/shares?point=' + enc(p.id) }, K.icon('folder-open'), K.t('Parcourir les fichiers'))
        : K.btn('Parcourir les fichiers', () => K.openPoint(p), 'btn-sm', {}, 'folder-open'),
      K.btn('Tester la restauration', () => K.testPoint(p, after), 'btn-sm', {}, 'badge-check'),
      K.can('admin') ? K.btn('Supprimer', () => K.deletePoint(p, after), 'btn-sm btn-danger', {}, 'trash-2') : null,
    ];
  };

  /* ------------------------------------------------------------------ ajout d'un cluster */
  function clusterForm(c) {
    const name = K.input({ value: c ? c.name : '', maxlength: 64 });
    const host = K.input({ value: c ? c.host : '', autocomplete: 'off' });
    const port = K.input({ value: c ? String(c.port) : '8006', inputmode: 'numeric' });
    const tid = K.input({ value: c ? c.token_id : 'kastel@pve!kastel', autocomplete: 'off' });
    const tsec = K.input({ type: 'password', autocomplete: 'new-password' });
    const work = K.input({ value: c ? c.work_dir : '/var/tmp/kastel' });
    const tbr = K.input({ value: c ? c.test_bridge : '' });
    const tst = K.input({ value: c ? c.transfer_storage : 'local' });
    const sshu = K.input({ value: c ? c.ssh_user : 'root' });
    const sshp = K.input({ value: c ? String(c.ssh_port) : '22', inputmode: 'numeric' });
    const fpBox = h('div');
    let fp = c ? c.fingerprint : null;
    const probe = async () => {
      fp = null;
      K.clear(fpBox).append(K.loading('Lecture du certificat…'));
      try {
        const r = await K.get('/api/v1/proxmox/probe?host=' + enc(host.value.trim()) + '&port=' + enc(port.value.trim() || '8006'));
        fp = r.fingerprint;
        K.clear(fpBox).append(K.note(h('span', {}, K.t('Empreinte SHA-256 présentée par {h} : ', { h: host.value.trim() }), h('div', { class: 'fp' }, fp),
          K.t('Comparer avec celle du nœud (Proxmox VE › nœud › Système › Certificats) avant de continuer : elle est épinglée et vérifiée à chaque connexion.')), 'warn'));
      } catch (e) { K.clear(fpBox).append(K.note(e.detail || e.message, 'danger')); }
    };
    if (c) fpBox.append(K.note(h('span', {}, K.t('Empreinte épinglée : '), h('div', { class: 'fp' }, c.fingerprint)), 'info'));
    K.modal(c ? K.t('Modifier {n}', { n: c.name }) : 'Ajouter un cluster Proxmox VE', h('div', { class: 'form' },
      c ? null : K.note('Aucun logiciel n\'est installé sur les nœuds : kastel utilise l\'API de Proxmox VE (jeton) et SSH (clé de l\'appliance) pour le chemin des données. Rôle du jeton et commandes à passer sur les nœuds : voir la documentation (docs/proxmox.md).', 'info'),
      K.field('Nom', name, 'Nom affiché dans kastel (ex. cluster-prod)'),
      h('div', { class: 'search-hero' }, K.field('Adresse d\'un nœud', host, 'Nom DNS ou adresse IP'), K.field('Port de l\'API', port), K.btn('Lire l\'empreinte', probe, '', {}, 'fingerprint')),
      fpBox,
      h('div', { class: 'form-grid' }, K.field('Jeton API (identifiant)', tid, 'utilisateur@domaine!nom'), K.field(c ? 'Secret du jeton (vide : inchangé)' : 'Secret du jeton', tsec, 'UUID affiché une seule fois par Proxmox VE')),
      K.advanced('Réglages', h('div', { class: 'form' },
        h('div', { class: 'form-grid' }, K.field('Compte SSH des nœuds', sshu), K.field('Port SSH', sshp)),
        K.field('Dossier de travail sur les nœuds', work, 'Images figées temporaires des VM allumées (supprimées après chaque point)'),
        h('div', { class: 'form-grid' }, K.field('Pont des tests de restaurabilité', tbr, 'Pont sans port physique (ex. vmbr9) ; vide : cartes coupées (link_down)'),
          K.field('Stockage de transfert', tst, 'Stockage « dir » qui reçoit l\'archive d\'un conteneur restauré (supprimée ensuite)'))))), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: c ? 'Enregistrer' : 'Ajouter', kind: 'btn-primary', icon: 'check', action: async () => {
        if (!fp) { K.toast('Lire et vérifier l\'empreinte d\'abord.', 'error'); return true; }
        const totp = await K.askTotp('Cluster Proxmox VE', 'L\'adresse, l\'empreinte et le compte SSH décident de la machine à laquelle kastel confie les VM.');
        if (totp === null) return true;
        const b = { totp, name: name.value.trim(), host: host.value.trim(), port: parseInt(port.value, 10) || 8006, token_id: tid.value.trim(), token_secret: tsec.value.trim() || null,
          fingerprint: fp, ssh_user: sshu.value.trim() || 'root', ssh_port: parseInt(sshp.value, 10) || 22, work_dir: work.value.trim(), test_bridge: tbr.value.trim(), transfer_storage: tst.value.trim() };
        if (c) await K.put('/api/v1/proxmox/clusters/' + enc(c.id), b);
        else await K.post('/api/v1/proxmox/clusters', b);
        K.toast(c ? 'Cluster enregistré.' : 'Cluster ajouté : confirmer maintenant la clé SSH de chaque nœud.', 'ok');
        K.refresh();
      } }], { wide: true, icon: 'server', tone: 'infra' });
  }

  /* ------------------------------------------------------------------ clé SSH d'un nœud */
  async function trustNode(c, name, n) {
    const ip = K.input({ value: n.ip || '', autocomplete: 'off' });
    const box = h('div');
    let fp = null;
    const read = async () => {
      fp = null;
      K.clear(box).append(K.loading('Lecture de la clé d\'hôte SSH…'));
      try {
        const r = await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/nodes/' + enc(name) + '/probe', { ip: ip.value.trim() });
        fp = r.host_fp;
        K.clear(box).append(K.note(h('span', {}, K.t('Clé ed25519 présentée par {h} : ', { h: r.ip }), h('div', { class: 'fp' }, fp),
          K.t('Comparer avec la sortie de « ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub » sur le nœud : elle est épinglée et vérifiée à chaque connexion.')), 'warn'));
      } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); }
    };
    K.modal(K.t('Accès SSH au nœud {n}', { n: name }), h('div', { class: 'form' },
      K.note(h('span', {}, K.t('Poser d\'abord la clé publique de l\'appliance dans /root/.ssh/authorized_keys du nœud, limitée à l\'adresse de l\'appliance (from="…") :'),
        h('pre', { class: 'pre' }, c.ssh_public_key || K.t('clé indisponible'))), 'info'),
      h('div', { class: 'search-hero' }, K.field('Adresse SSH du nœud', ip), K.btn('Lire la clé', read, '', {}, 'fingerprint')), box), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Épingler et essayer', kind: 'btn-primary', icon: 'check', action: async () => {
        if (!fp) { K.toast('Lire et vérifier la clé d\'abord.', 'error'); return true; }
        const totp = await K.askTotp('Épingler et essayer', 'kastel enverra les sauvegardes et les restaurations à ce nœud.');
        if (totp === null) return true;
        const r = await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/nodes/' + enc(name) + '/trust', { totp, ip: ip.value.trim(), host_fp: fp });
        K.toast(K.t('Accès SSH vérifié : {v}', { v: (r.version || '').split('\n')[0] }), 'ok');
        K.refresh();
      } }], { wide: true, icon: 'key-round', tone: 'infra' });
  }

  /* ------------------------------------------------------------------ affectations de SLA */
  async function assignForm(c) {
    const [obj, slas] = await Promise.all([K.get('/api/v1/proxmox/clusters/' + enc(c.id) + '/objects'), K.get('/api/v1/slas')]);
    const kind = K.select([['pve-guest', K.t('Invité (VM ou conteneur)')], ['pve-tag', K.t('Étiquette Proxmox VE')], ['pve-pool', K.t('Pool')]], 'pve-guest');
    const ref = K.select([], '');
    const sla = K.select([['', K.t('— aucun (retirer l\'affectation) —')]].concat(slas.map((s) => [s.id, s.name])), slas[0] ? slas[0].id : '');
    const fill = () => {
      const items = kind.value === 'pve-guest' ? obj.guests.map((g) => [String(g.vmid), g.vmid + ' · ' + (g.name || '') + ' (' + (g.type === 'lxc' ? K.t('conteneur') : 'VM') + ', ' + g.node + ')'])
        : kind.value === 'pve-tag' ? obj.tags.map((t) => [t, t]) : obj.pools.map((p) => [p, p]);
      K.clear(ref).append(...items.map(([v, l]) => h('option', { value: v }, l)));
    };
    kind.addEventListener('change', fill); fill();
    K.modal(K.t('Affecter un SLA dans {n}', { n: c.name }), h('div', { class: 'form' },
      K.note('Ordre de résolution : invité, puis étiquette (affectée ici, ou « kastel-<nom du SLA> » posée dans Proxmox VE), puis pool. Les nouveaux invités d\'une étiquette ou d\'un pool sont protégés au prochain inventaire (10 min).', 'info'),
      h('div', { class: 'form-grid' }, K.field('Objet', kind), K.field('Désignation', ref)), K.field('SLA', sla)), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        if (!ref.value) { K.toast('Aucun objet de ce type dans le cluster.', 'error'); return true; }
        const label = ref.options[ref.selectedIndex] ? ref.options[ref.selectedIndex].textContent : ref.value;
        const r = await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/assignments', { sla_id: sla.value || null, kind: kind.value, ref: ref.value, label });
        K.toast(K.t('{n} invités, {p} protégés.', { n: r.sync.vms, p: r.sync.protected }), 'ok'); K.refresh();
      } }], { wide: true, icon: 'calendar-clock', tone: 'protect' });
  }

  const KIND = { 'pve-guest': 'invité', 'pve-tag': 'étiquette', 'pve-pool': 'pool' };

  K.pages.proxmox = {
    title: 'Proxmox VE',
    async render(el) {
      const cls = await K.get('/api/v1/proxmox/clusters');
      el.append(K.tabs(K.HV_TABS, 'proxmox'));
      el.append(K.pageHead(null, 'Les clusters Proxmox VE dont kastel sauvegarde les VM et les conteneurs, sans rien installer sur les nœuds : API REST (jeton, certificat épinglé) pour le pilotage, SSH (clé de l\'appliance, clé d\'hôte épinglée) pour les données.',
        [K.can('admin') ? K.btn('Ajouter un cluster', () => clusterForm(null), 'btn-primary', {}, 'plus') : null]));
      K.master(el, {
        search: false,
        groups: [{ key: 'p', title: 'Clusters Proxmox VE', icon: 'server', items: cls, id: (c) => c.id, cols: 3,
          empty: K.empty('server', 'Aucun cluster Proxmox VE', 'Ajouter un nœud ou un cluster Proxmox VE dont les VM et conteneurs sont à protéger.', K.can('admin') ? [K.btn('Ajouter un cluster', () => clusterForm(null), 'btn-primary', {}, 'plus')] : null, true),
          row: (c) => {
            const nn = Object.keys(c.nodes), ok = nn.filter((n) => c.nodes[n].host_fp).length;
            return { icon: 'server', tone: 'infra', name: c.name, sub: c.host + ':' + c.port,
              cols: [['Nœuds (SSH épinglé)', ok + ' / ' + nn.length], ['Invités', String(c.guests)], ['Protégés', String(c.protected)]],
              end: [ok < nn.length ? K.pill('SSH à confirmer', 'warn', 'key-round') : K.pill('prêt', 'ok')] };
          } }],
        detail(c) {
          const nodes = Object.keys(c.nodes).sort();
          const body = h('div', {},
            K.summary([['API', c.host + ':' + c.port], ['Jeton', h('span', { class: 'mono-sm' }, c.token_id)], ['Empreinte SHA-256', h('span', { class: 'fp' }, c.fingerprint)],
              ['Compte SSH', c.ssh_user + ' · ' + K.t('port') + ' ' + c.ssh_port], ['Dossier de travail', h('span', { class: 'mono-sm' }, c.work_dir)],
              ['Pont des tests', c.test_bridge || K.t('cartes coupées (link_down)')], ['Stockage de transfert', c.transfer_storage], ['Invités', String(c.guests)], ['Protégés', String(c.protected)]]),
            K.dsection('Nœuds', 'server', K.table([
              { label: 'Nœud', key: 'n' }, { label: 'Adresse SSH', render: (r) => r.ip || '—' },
              { label: 'Clé d\'hôte', render: (r) => r.host_fp ? h('span', { class: 'mono-sm' }, r.host_fp) : K.pill('à confirmer', 'warn') },
              { label: '', render: (r) => K.can('admin') ? K.btn(r.host_fp ? 'Changer…' : 'Confirmer la clé…', () => trustNode(c, r.n, r), 'btn-sm', {}, 'key-round') : null }],
            nodes.map((n) => ({ n, ...c.nodes[n] })), { compact: true, empty: 'Aucun nœud.' })),
            K.dsection('Clé publique SSH de l\'appliance', 'key-round', h('pre', { class: 'pre' }, c.ssh_public_key || '—')));
          const asg = h('div', {}, K.loading());
          body.append(K.dsection('Affectations de SLA', 'calendar-clock', asg));
          K.get('/api/v1/proxmox/clusters/' + enc(c.id) + '/assignments').then((rows) => K.clear(asg).append(K.table([
            { label: 'Objet', render: (a) => K.t(KIND[a.kind] || a.kind) }, { label: 'Désignation', key: 'label' }, { label: 'SLA', key: 'sla_name' },
            { label: '', render: (a) => K.can('operator') ? K.btn('Retirer', async () => {
              await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/assignments', { sla_id: null, kind: a.kind, ref: a.ref, label: a.label });
              K.toast('Affectation retirée.', 'ok'); K.refresh();
            }, 'btn-sm btn-ghost', {}, 'x') : null }], rows, { compact: true, empty: 'Aucune affectation.' })))
            .catch((e) => K.clear(asg).append(K.note(e.detail || e.message, 'danger')));
          return { icon: 'server', tone: 'infra', title: c.name, sub: c.host, body,
            actions: [K.can('operator') ? K.btn('Actualiser l\'inventaire', async () => { const r = await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/sync');
              K.toast(K.t('{n} invités, {p} protégés.', { n: r.vms, p: r.protected }), 'ok'); K.refresh(); }, '', {}, 'refresh-cw') : null,
            K.can('operator') ? K.btn('Affecter un SLA…', () => assignForm(c), '', {}, 'calendar-clock') : null,
            K.can('admin') ? K.btn('Actualiser les nœuds', async () => { await K.post('/api/v1/proxmox/clusters/' + enc(c.id) + '/nodes/refresh'); K.refresh(); }, '', {}, 'server') : null,
            K.can('admin') ? K.btn('Modifier…', () => clusterForm(c), '', {}, 'pencil') : null,
            K.can('admin') ? K.btn('Retirer', () => K.confirmDanger('Retirer le cluster Proxmox VE', 'Ses affectations de SLA et son inventaire sont oubliés ; les points déjà sauvegardés restent dans les dépôts.', c.name, async () => {
              await K.del('/api/v1/proxmox/clusters/' + enc(c.id)); K.toast('Cluster retiré.', 'ok'); K.refresh();
            }), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
    }
  };
})();
