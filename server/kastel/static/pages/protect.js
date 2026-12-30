/* kastel — protection : machines virtuelles (protégées ou non, détail avec points et sessions), points de
   restauration, actions sur un point (restaurer la VM, tester la restauration, parcourir les fichiers, supprimer). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  /* ------------------------------------------------------------------ résultat d'un test de restaurabilité */
  K.verifDetail = function (d) {
    if (!d) return null;
    const row = (ok, txt, val) => h('li', { class: ok === null ? 'off' : ok ? 'ok' : 'ko' }, K.icon(ok === null ? 'circle-minus' : ok ? 'circle-check' : 'circle-x'), h('span', {}, txt), h('span', { class: (val || '').length > 40 ? 'muted long' : 'muted' }, val || ''));
    const ping = d.ping || null;
    if (d.heartbeat !== undefined || (d.host && d.datastore === undefined && d.vmid === undefined && d.agent_s === undefined && d.exec === undefined)) {
      // Hyper-V : VM de test sans réseau (ou commutateur privé) ; preuve = pulsation des services d'intégration
      return h('ul', { class: 'verif-steps' },
        row(d.restore_s !== undefined, 'VM de test restaurée sur l\'hôte Hyper-V', d.restore_s !== undefined ? K.secs(d.restore_s) : ''),
        row(d.tools_s !== undefined ? true : d.restore_s !== undefined && d.ok === false ? false : null, 'Démarrage et pulsation des services d\'intégration', d.tools_s !== undefined ? K.secs(d.tools_s) : ''),
        d.error ? h('li', { class: 'ko' }, K.icon('triangle-alert'), h('span', {}, d.error), h('span')) : null,
        d.total_s !== undefined ? h('li', { class: 'ok' }, K.icon('timer'), h('span', {}, 'Durée totale du test'), h('span', { class: 'muted' }, K.secs(d.total_s))) : null);
    }
    if (d.agent_s !== undefined || d.exec !== undefined || d.network && d.vmid !== undefined || (d.addresses && !d.ping)) {
      // Proxmox VE : agent QEMU qui répond et rapporte ses adresses (VM), commande exécutée (conteneur)
      return h('ul', { class: 'verif-steps' },
        row(d.restore_s !== undefined, K.t('Invité de test restauré ({r})', { r: K.t(d.network || '') }), d.restore_s !== undefined ? K.secs(d.restore_s) : ''),
        d.exec !== undefined ? row(true, 'Commande exécutée dans le conteneur', d.exec)
          : row(d.agent_s !== undefined ? true : d.ok === false ? false : null, 'Agent QEMU joignable', d.agent_s !== undefined ? K.secs(d.agent_s) : ''),
        d.exec !== undefined ? null : row(d.addresses && d.addresses.length ? true : d.ok === false ? false : null, 'Adresses rapportées par l\'agent', (d.addresses || []).slice(0, 3).join(', ')),
        d.error ? h('li', { class: 'ko' }, K.icon('triangle-alert'), h('span', {}, d.error), h('span')) : null,
        d.total_s !== undefined ? h('li', { class: 'ok' }, K.icon('timer'), h('span', {}, 'Durée totale du test'), h('span', { class: 'muted' }, K.secs(d.total_s))) : null);
    }
    return h('ul', { class: 'verif-steps' },
      row(d.restore_s !== undefined, 'VM de test restaurée sur le réseau isolé', d.restore_s !== undefined ? K.secs(d.restore_s) : ''),
      row(d.tools_s !== undefined ? true : d.restore_s !== undefined && d.ok === false ? false : null, 'Démarrage et VMware Tools au vert', d.tools_s !== undefined ? K.secs(d.tools_s) : ''),
      row(ping ? !!ping.ok : (d.tools_s !== undefined && d.ok === false ? false : null), ping ? K.t('Ping de {a}', { a: ping.address }) : 'Ping sur le réseau isolé', ping && ping.ok ? ping.rtt_ms + ' ms' : ''),
      d.error ? h('li', { class: 'ko' }, K.icon('triangle-alert'), h('span', {}, d.error), h('span')) : null,
      d.total_s !== undefined ? h('li', { class: 'ok' }, K.icon('timer'), h('span', {}, 'Durée totale du test'), h('span', { class: 'muted' }, K.secs(d.total_s))) : null);
  };

  /* Cohérence réellement obtenue (relue après le snapshot) : contrôles préalables, scripts, writers VSS du manifeste,
     troncature des journaux SQL. d = consistency_detail du point (VM). */
  K.coherenceDetail = function (d) {
    if (!d || typeof d !== 'object' || !d.level) return null;
    const row = (ok, txt, val) => h('li', { class: ok === null || ok === undefined ? 'off' : ok ? 'ok' : 'ko' }, K.icon(ok === null || ok === undefined ? 'circle-minus' : ok ? 'circle-check' : 'circle-x'), h('span', {}, txt), h('span', { class: (val || '').length > 40 ? 'muted long' : 'muted' }, val || ''));
    const METH = { vss: 'writers VSS', scripts: 'scripts pré et post', 'vss-fs': 'VSS sans writer', fsfreeze: 'gel des systèmes de fichiers', aucune: 'aucune' };
    const REQ = { required: 'exigée', preferred: 'préférée', disabled: 'désactivée' };
    const items = [row(d.level === 'applicative' || d.level === 'arrêt', K.t('Niveau obtenu : {n}', { n: K.t(d.level) }), K.t('méthode : {m}', { m: K.t(METH[d.method] || d.method) }) + ' · ' + K.t('demandée : {r}', { r: K.t(REQ[d.requested] || d.requested) }))];
    if (d.windows && d.quiesced) items.push(row(true, 'Type de sauvegarde VSS', String(d.backup_type_seen || d.vss_type || '—')));
    for (const c of d.checks || []) items.push(row(c.ok, K.t(c.message)));
    for (const x of d.scripts || []) items.push(row(x.rc === 0, K.t(x.label), x.error ? K.t(x.error) : x.timeout ? K.t('délai dépassé') : K.t('code {c} · {s} s', { c: x.rc, s: x.seconds })));
    if (d.writers && d.writers.length) {
      items.push(h('li', { class: d.writers_failed && d.writers_failed.length ? 'ko' : 'ok' }, K.icon('layers'), h('span', {}, K.t('Writers VSS du snapshot ({n})', { n: d.writers.length })),
        h('span', { class: 'muted long' }, d.writers.map((w) => w.name + (w.components.length ? ' (' + w.components.length + ')' : '') + (w.succeeded ? '' : ' ✗')).join(', '))));
    }
    if (d.writers_failed && d.writers_failed.length) items.push(row(false, 'Writers en échec', d.writers_failed.join(', ')));
    if (d.sql_databases && d.sql_databases.length) items.push(row(true, K.t('Bases SQL Server du snapshot ({n})', { n: d.sql_databases.length }), d.sql_databases.join(', ')));
    const t = d.sql_truncation;
    if (t) {
      if (t.skipped) items.push(row(false, 'Troncature des journaux SQL', K.t(t.skipped)));
      for (const i of t.instances || []) for (const b of i.databases || []) {
        items.push(row(b.recovery === 'SIMPLE' ? null : b.truncated, K.t('Journal SQL {i}/{b}', { i: i.instance, b: b.name }),
          (b.truncated ? K.t('tronqué') : b.error || K.t('mode {m}', { m: b.recovery }))
            + (b.log_active_mb_before !== null && b.log_active_mb_before !== undefined ? ' · ' + K.t('journal actif {a} Mo → {b} Mo', { a: b.log_active_mb_before, b: b.log_active_mb_after }) : '')
            + (b.log_used_before !== null && b.log_used_before !== undefined ? ' · ' + K.t('VLF occupés {a} % → {b} %', { a: b.log_used_before, b: b.log_used_after }) : '')));
      }
      for (const e of (t.errors || []).filter((e) => !/\//.test(e))) items.push(row(false, 'Troncature des journaux SQL', e));
    }
    return h('details', { class: 'coherence' }, h('summary', {}, K.icon('shield-check', 'ico-sm'), K.t('Cohérence : {n}', { n: K.t(d.level) }) + (d.applications && d.applications.length ? ' · ' + d.applications.join(', ') : '')),
      h('ul', { class: 'verif-steps' }, items));
  };

  /* ------------------------------------------------------------------ restauration de VM (formulaire) */
  K.restoreVm = async function (p, vcId) {
    if ((p.vm_uuid || '').startsWith('hv-') && K.restoreHvVm) return K.restoreHvVm(p);
    if (K.isPvePoint && K.isPvePoint(p)) return K.restorePve(p);
    const hosts = vcId ? await K.get('/api/v1/vcenters/' + enc(vcId) + '/hosts') : [];
    const origHost = p.vm.host, origDs = p.vm.datastore;
    const name = K.input({ value: (p.vm_name || 'vm') + '-restauree', maxlength: 80 });
    const host = K.select([['', K.t('Hôte d\'origine') + (origHost ? ' (' + origHost + ')' : '')]].concat(hosts.map((x) => [x.name, x.name + ' · ' + x.datacenter])), '');
    const ds = K.select([], '');
    const net = K.select([], '');
    const fill = () => {
      const hh = hosts.find((x) => x.name === (host.value || origHost));
      K.clear(ds).append(h('option', { value: '' }, K.t('Datastore d\'origine') + (origDs ? ' (' + origDs + ')' : '')),
        ...(hh ? hh.datastores : []).map((d) => h('option', { value: d.name }, d.name + ' · ' + K.bytes(d.free) + ' ' + K.t('libres'))));
      K.clear(net).append(h('option', { value: '' }, K.t('Réseaux d\'origine')),
        ...(hh ? hh.networks : []).map((n) => h('option', { value: n }, n)));
    };
    host.addEventListener('change', fill); fill();
    const pw = K.check('Démarrer la VM après la restauration', false);
    const mac = K.check('Garder les adresses MAC d\'origine', false, {}, 'Seulement si la VM d\'origine n\'existe plus (sinon conflit d\'adresse).');
    const disks = (p.disks || []).reduce((a, d) => a + (d.capacity || 0), 0);
    K.modal('Restaurer la VM', h('div', { class: 'form' },
      K.summary([['Point', p.id], ['VM', p.vm_name], ['Créé le', K.date(p.created)], ['Disques', K.plural((p.disks || []).length, 'disque') + ' · ' + K.bytes(disks)],
        ['Vérification', K.verifState(p.verified)]]),
      K.field('Nom de la nouvelle VM', name, 'La VM d\'origine n\'est jamais écrasée.'),
      h('div', { class: 'form-grid' }, K.field('Hôte', host), K.field('Datastore', ds), K.field('Réseau des cartes', net)),
      pw.el, mac.el), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        const r = await K.post('/api/v1/points/' + enc(p.id) + '/restore', { name: name.value.trim(), host: host.value || null, datastore: ds.value || null,
          network: net.value || null, power_on: pw.input.checked, keep_mac: mac.input.checked });
        K.watchSession(r.session, K.t('Restauration de {n}', { n: name.value.trim() }), { icon: 'rotate-ccw' });
      } }], { wide: true, icon: 'rotate-ccw', tone: 'restore' });
  };

  K.testPoint = async function (p, after) {
    const r = await K.post('/api/v1/points/' + enc(p.id) + '/test', {});
    await K.watchSession(r.session, K.t('Test de restaurabilité de {n}', { n: p.vm_name }), { icon: 'badge-check' });
    if (after) after();
  };

  K.openPoint = async function (p) {
    const back = K.modal('Ouverture du point', h('div', {}, K.loading('Montage du point en lecture seule (disques, partitions, LVM)…')), [], { icon: 'folder-open', tone: 'restore' });
    try {
      const m = await K.post('/api/v1/points/' + enc(p.id) + '/mount', {});
      back.close();
      K.go('explore?mid=' + enc(m.id));
    } catch (e) { back.close(); K.err(e); }
  };

  K.deletePoint = function (p, after) {
    K.confirmDanger('Supprimer le point', K.t('Le point {p} de {v} sera oublié ; ses blocs non partagés seront libérés au prochain nettoyage du dépôt.', { p: p.id, v: p.vm_name }), p.id, async (_, totp) => {
      await K.post('/api/v1/points/' + enc(p.id) + '/delete', { totp: totp || null });
      K.toast('Point supprimé.', 'ok');
      if (after) after();
    });
  };

  K.pointActions = function (p, vcId, after) {
    if (p.type === 'fichiers' && K.sharePointActions) return K.sharePointActions(p, after);
    if (K.isPvePoint && K.isPvePoint(p)) return K.pvePointActions(p, after);
    if (!K.can('operator')) return [];
    return [
      K.btn('Restaurer la VM…', () => K.restoreVm(p, vcId), 'btn-sm', {}, 'rotate-ccw'),
      K.btn('Parcourir les fichiers', () => K.openPoint(p), 'btn-sm', {}, 'folder-open'),
      K.btn('Tester la restauration', () => K.testPoint(p, after), 'btn-sm', {}, 'badge-check'),
      K.can('admin') ? K.btn('Supprimer', () => K.deletePoint(p, after), 'btn-sm btn-danger', {}, 'trash-2') : null,
    ];
  };

  K.pointsTable = function (pts, vcId, after) {
    return K.table([
      { label: 'Point', render: (p) => h('span', { class: 'mono-sm' }, p.id) },
      { label: 'Date', render: (p) => K.date(p.created) },
      { label: 'Type', render: (p) => K.pill(p.kind, p.kind === 'complet' ? 'info' : 'off', false) },
      { label: 'Cohérence', render: (p) => {
        const d = p.consistency_detail && typeof p.consistency_detail === 'object' && p.consistency_detail.level ? p.consistency_detail : null;
        return h('span', { title: d && d.writers && d.writers.length ? d.writers.map((w) => w.name).join(', ') : '' }, K.consist(p.consistency),
          d && d.applications && d.applications.length ? h('span', { class: 'muted' }, ' · ' + d.applications.join(', ')) : null);
      } },
      { label: 'Lus', cls: 'num', render: (p) => K.bytes(p.bytes_read) },
      { label: 'Stockés', cls: 'num', render: (p) => K.bytes(p.bytes_stored) },
      { label: 'Fichiers indexés', cls: 'num', render: (p) => p.indexed ? String(p.files) : '—' },
      { label: 'Vérification', render: (p) => K.verifState(p.verified) },
      { label: '', render: (p) => h('div', { class: 'btn-row' }, K.pointActions(p, vcId, after)) },
    ], pts, { empty: 'Aucun point de restauration.' });
  };

  K.sessionsTable = (rows) => K.table([
    { label: 'Type', render: (s) => h('span', { class: 'kind-cell' }, K.icon(K.KIND_ICON[s.kind] || 'activity'), K.t(K.KIND_LABEL[s.kind] || s.kind)) },
    { label: 'Créée', render: (s) => K.date(s.created) },
    { label: 'Durée', render: (s) => s.ended && s.started ? K.span(s.ended - s.started) : '—' },
    { label: 'État', render: (s) => K.sessState(s.state) },
    { label: 'Par', key: 'actor' },
    { label: '', render: (s) => K.btn('Journal', () => K.watchSession(s.id, K.t(K.KIND_LABEL[s.kind] || s.kind)), 'btn-sm btn-ghost', {}, 'file-text') },
  ], rows, { compact: true, empty: 'Aucune session.' });

  /* ------------------------------------------------------------------ machines virtuelles */
  // origine du SLA rendue par le serveur (« étiquette X », « dossier X », « pool X », « VM », « conteneur ») : mot traduit, nom gardé
  K.slaSource = (x) => x && x.replace(/^(étiquette|dossier|pool|conteneur|VM|règle|exception)(?= |$)/, (w) => K.t(w));
  K.pages.vms = {
    title: 'Machines virtuelles',
    async render(el) {
      const vms = await K.get('/api/v1/vms');
      const prot = vms.filter((v) => v.sla_id), unprot = vms.filter((v) => !v.sla_id);
      const row = (v) => ({ icon: 'monitor', tone: v.sla_id ? 'protect' : 'system', name: v.name, sub: v.sla_name ? K.t('SLA {s}', { s: v.sla_name }) + (v.sla_source ? ' · ' + K.t('par {x}', { x: K.slaSource(v.sla_source) }) : '') : (v.guest_os || ''),
        cols: v.sla_id ? [['RPO', K.rpo(v.rpo_s, v.frequency_hours)], ['RPO prouvé', v.proven_rpo_s === null ? K.pill('non testé', 'off') : K.span(v.proven_rpo_s)], ['Points', String(v.points)]]
          : [['Alimentation', v.power === 'poweredOn' ? K.pill('allumée', 'ok', 'power') : K.pill('éteinte', 'off', 'power')], [v.uuid.startsWith('pve-') ? 'Nœud' : 'Hôte', v.host || '—'], [v.uuid.startsWith('pve-') ? 'Agent invité' : v.uuid.startsWith('hv-') ? 'Services d\'intégration' : 'VMware Tools', v.tools || '—']],
        end: [v.active_session ? K.pill(K.t(K.KIND_LABEL[v.active_kind] || v.active_kind), 'info', 'activity') : null, K.vmState(v.state)] });
      const ref = K.master(el, {
        filters: [{ key: 'ok', label: 'Protégées', icon: 'shield-check', test: (v) => v.state === 'protégée' },
          { key: 'bad', label: 'À surveiller', icon: 'triangle-alert', test: (v) => v.state === 'échec' || v.state === 'RPO dépassé' },
          { key: 'unverified', label: 'Sans point vérifié', icon: 'circle-minus', test: (v) => !!v.sla_id && !v.proven_point }],
        tools: [K.can('operator') ? K.btn('Actualiser l\'inventaire', async () => {
          const vcs = await K.get('/api/v1/vcenters');
          for (const vc of vcs) await K.post('/api/v1/vcenters/' + enc(vc.id) + '/sync');
          const hv = await K.get('/api/v1/hyperv/agents');
          for (const a of hv.agents.filter((x) => x.online)) { try { await K.post('/api/v1/hyperv/agents/' + enc(a.id) + '/refresh'); } catch (e) { K.toast(a.host + ' : ' + K.t(e.detail || e.message), 'warn'); } }
          const pcs = await K.get('/api/v1/proxmox/clusters');
          for (const pc of pcs) await K.post('/api/v1/proxmox/clusters/' + enc(pc.id) + '/sync');
          K.toast('Inventaire actualisé.', 'ok'); K.refresh();
        }, 'btn-sm', {}, 'refresh-cw') : null],
        groups: [
          { key: 'vm', title: 'VM protégées', icon: 'shield-check', items: prot, id: (v) => v.uuid, cols: 3, row,
            empty: K.empty('shield', 'Aucune VM protégée', 'Un SLA affecté à un dossier, une étiquette ou une VM protège ses VM, y compris les nouvelles.', [h('a', { class: 'btn', href: '#/slas' }, 'SLA')], true) },
          { key: 'u', title: 'VM non protégées', icon: 'monitor', items: unprot, id: (v) => v.uuid, cols: 3, row, hideIfEmpty: true },
        ],
        detail(v) {
          const body = h('div', {}, K.loading());
          K.get('/api/v1/vms/' + enc(v.uuid)).then((d) => {
            K.add(K.clear(body),
              K.summary([['SLA', d.sla_name ? d.sla_name + ' (' + K.t('par {x}', { x: K.slaSource(d.sla_source) || '—' }) + ')' : K.pill('aucun', 'off')], ['Système invité', d.guest_os],
                ['Alimentation', d.power === 'poweredOn' ? 'allumée' : 'éteinte'], [d.uuid.startsWith('pve-') ? 'Agent invité' : d.uuid.startsWith('hv-') ? 'Services d\'intégration' : 'VMware Tools', d.tools], [d.uuid.startsWith('pve-') ? 'Nœud Proxmox VE' : 'Hôte', d.host], ['UUID', h('span', { class: 'mono-sm' }, d.uuid)],
                ['Dernier point', d.last_created ? K.date(d.last_created) : '—'], ['RPO', K.rpo(d.rpo_s, d.frequency_hours)],
                ['Dernier point vérifié', d.proven_created ? K.date(d.proven_created) : K.pill('aucun', 'off')], ['RPO prouvé', d.proven_rpo_s === null ? '—' : K.span(d.proven_rpo_s)],
                ['Stocké', K.bytes(d.stored)], d.last_error ? ['Dernière erreur', h('span', { class: 'txt-danger' }, d.last_error)] : null]),
              // module Reprise (0.6.2) : niveau, schéma de reprise, note de conformité, 3-2-1-1-0, PCA, exception
              K.dsection('Reprise', 'life-buoy', K.repriseVmPanel(d.uuid)),
              // identifiant invité de la VM et journaux SQL Server (0.6.4) : vSphere seulement, SQL sous Windows
              K.guestCredVmBlock && K.can('operator') && !/^(pve|hv)-/.test(d.uuid) ? K.dsection('Identifiant invité', 'key-round', K.guestCredVmBlock(d)) : null,
              K.sqlVmBlock && !/^(pve|hv)-/.test(d.uuid) && K.vmSystem(d.guest_os) === 'windows' ? K.dsection('SQL Server', 'database', K.sqlVmBlock(d)) : null,
              K.dsection(K.t('Points de restauration ({n})', { n: d.points_list.length }), 'history',
                d.points_list.length ? d.points_list.slice(0, 30).map((p) => h('div', { class: 'detail-point' },
                  h('div', { class: 'btn-row' }, h('b', {}, K.date(p.created)), K.verifState(p.verified), h('span', { class: 'muted' }, K.consist(p.consistency))),
                  p.verify_detail ? K.verifDetail(p.verify_detail) : null,
                  K.coherenceDetail(p.consistency_detail),
                  h('div', { class: 'btn-row' }, K.pointActions(p, d.vcenter_id, () => K.refresh())))) : h('p', { class: 'muted' }, 'Aucun point.')),
              K.dsection('Sessions récentes', 'activity', K.sessionsTable(d.sessions.slice(0, 15))));
          }).catch((e) => K.clear(body).append(K.note(e.detail || e.message, 'danger')));
          return { icon: 'monitor', tone: v.sla_id ? 'protect' : 'system', title: v.name, sub: v.sla_name ? 'SLA ' + v.sla_name : 'non protégée', status: [K.vmState(v.state)], body,
            actions: K.can('operator') && v.sla_id ? [K.btn('Sauvegarder maintenant', async () => {
              const r = await K.post('/api/v1/vms/' + enc(v.uuid) + '/backup');
              K.watchSession(r.session, K.t('Sauvegarde de {n}', { n: v.name }), { icon: 'save', onDone: () => K.refresh() });
            }, 'btn-primary', {}, 'save')] : null };
        },
      });
      void ref;
      el.prepend(K.pageHead(null, 'Les VM des inventaires vCenter et Hyper-V et les VM et conteneurs de Proxmox VE, leur SLA (affecté directement, par étiquette, par dossier, par hôte ou par cluster) et leur RPO nominal et prouvé.', null,
        { stats: [[null, String(prot.length), 'protégées'], [null, String(unprot.length), 'non protégées'], [null, String(prot.filter((v) => v.proven_point).length), 'RPO prouvé']] }));
    }
  };

  /* ------------------------------------------------------------------ points de restauration */
  K.pages.points = {
    title: 'Points de restauration',
    async render(el) {
      const [pts, vms] = await Promise.all([K.get('/api/v1/points'), K.get('/api/v1/vms')]);
      const vc = {}; for (const v of vms) vc[v.uuid] = v.vcenter_id;
      const verified = pts.filter((p) => p.verified === 'vérifié').length;
      el.append(K.pageHead(null, 'Chaque point est une image complète de la VM ou du partage dans le dépôt (blocs adressés par leur contenu) : toute restauration part directement du point voulu.', null,
        { stats: [[null, String(pts.length), 'points'], [null, String(verified), 'vérifiés'], [null, K.bytes(pts.reduce((a, p) => a + p.bytes_stored, 0)), 'stockés']] }));
      const byVm = {};
      for (const p of pts) (byVm[p.vm_name] = byVm[p.vm_name] || []).push(p);
      const names = Object.keys(byVm).sort();
      if (!names.length) { el.append(K.empty('history', 'Aucun point de restauration', 'Les points apparaissent après la première sauvegarde d\'une VM protégée.')); return; }
      for (const n of names) {
        el.append(K.card(n, K.pointsTable(byVm[n], vc[byVm[n][0].vm_uuid], () => K.refresh()), null, byVm[n][0].type === 'fichiers' ? 'folder-tree' : 'monitor'));
      }
    }
  };
})();
