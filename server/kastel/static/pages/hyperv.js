/* kastel — Hyper-V : hôtes Hyper-V (agent kastel-hv-agent sur chaque hôte, connexion sortante HTTPS vers l'appliance,
   certificat épinglé), enrôlement d'un hôte (jeton à usage unique), inventaire, commutateur privé des tests,
   affectations de SLA (VM, hôte, cluster, étiquette #kastel-<sla> dans les notes) et restauration d'un point
   Hyper-V (hôte cible, dossier, commutateur). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const SW_TYPE = { Private: 'privé', Internal: 'interne', External: 'externe' };
  const KIND = { 'hv-vm': 'VM', 'hv-host': 'Hôte', 'hv-cluster': 'Cluster' };

  const copier = async (txt) => {
    try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'warn'); }
  };
  const copyBox = (txt) => h('div', { class: 'btn-row' }, h('code', { class: 'mono wrap' }, document.createTextNode(txt)), K.btn('Copier', () => copier(txt), 'btn-sm btn-ghost', {}, 'copy'));

  /* ------------------------------------------------------------------ enrôlement d'un hôte */
  async function addHost() {
    const totp = await K.askTotp('Ajouter un hôte Hyper-V', 'Le jeton d\'enrôlement donne à un nouvel agent l\'accès à l\'appliance.');
    if (totp === null) return;
    const r = await K.post('/api/v1/hyperv/enrolments', { totp });
    const dl = async () => {
      const res = await fetch(r.download, { credentials: 'same-origin' });
      if (!res.ok) { let d = 'HTTP ' + res.status; try { d = (await res.json()).detail || d; } catch (_) { /* corps non JSON */ } K.toast(K.t(d), 'error'); return; }
      const url = URL.createObjectURL(await res.blob());
      const a = h('a', { href: url, download: 'kastel-hv-agent.exe' }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    };
    K.modal('Ajouter un hôte Hyper-V', h('div', { class: 'form' },
      K.note('L\'agent kastel-hv-agent s\'installe sur chaque hôte Hyper-V (Windows Server 2016 et suivants, chaque nœud d\'un cluster). Il ne reçoit aucune connexion : il joint l\'appliance en HTTPS (443) et vérifie l\'empreinte de son certificat.', 'info'),
      h('div', { class: 'label-upper' }, '1. Télécharger l\'agent'),
      r.binary ? h('div', { class: 'btn-row' }, K.btn('Télécharger kastel-hv-agent.exe', dl, '', {}, 'download'))
        : K.note('Agent Windows absent de cette appliance (paquet construit sans l\'agent).', 'warn'),
      h('div', { class: 'label-upper' }, '2. Sur l\'hôte, dans PowerShell en administrateur'),
      copyBox(r.command),
      h('div', { class: 'label-upper' }, '3. Vérifier'),
      K.summary([['Adresse de l\'appliance', r.appliance], ['Empreinte SHA-256 du certificat', h('span', { class: 'fp' }, r.fingerprint)],
        ['Jeton d\'enrôlement', h('code', { class: 'mono-sm' }, document.createTextNode(r.token))], ['Valable jusqu\'au', K.date(r.expires)]]),
      K.note('Jeton à usage unique, valable 24 h, affiché une seule fois. L\'hôte apparaît dans la liste dès son premier contact.', 'warn')), [
      { label: 'Fermer', kind: 'btn-primary', action: () => K.refresh() }], { wide: true, icon: 'server', tone: 'infra' });
  }

  function testSwitch(a) {
    const priv = (a.switches || []).filter((s) => s.type === 'Private');
    const sel = K.select([['', K.t('Aucun : cartes de la VM de test non connectées')]].concat(priv.map((s) => [s.name, s.name])), a.test_switch || '');
    K.modal(K.t('Réseau des tests de {h}', { h: a.host }), h('div', { class: 'form' },
      K.note('Les tests de restaurabilité démarrent la VM restaurée sans réseau, ou sur un commutateur privé de l\'hôte (aucune sortie). La preuve est la pulsation des services d\'intégration.', 'info'),
      priv.length ? null : K.note('Aucun commutateur privé sur cet hôte (New-VMSwitch -SwitchType Private).', 'warn'),
      K.field('Commutateur privé', sel)), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        await K.put('/api/v1/hyperv/agents/' + enc(a.id) + '/test-switch', { switch: sel.value || null });
        K.toast('Réseau des tests enregistré.', 'ok'); K.refresh();
      } }], { icon: 'network', tone: 'infra' });
  }

  /* ------------------------------------------------------------------ affectations de SLA */
  async function assignDlg(agents, slas, preset) {
    const vms = (await K.get('/api/v1/vms')).filter((v) => v.uuid.startsWith('hv-'));
    const kind = K.select([['hv-vm', K.t('VM')], ['hv-host', K.t('Hôte')], ['hv-cluster', K.t('Cluster')]], (preset && preset.kind) || 'hv-host');
    const ref = K.select([], '');
    const sla = K.select([['', K.t('Aucun (retirer l\'affectation)')]].concat(slas.map((s) => [s.id, s.name])), (preset && preset.sla_id) || '');
    const fill = () => {
      const opts = kind.value === 'hv-vm' ? vms.map((v) => [v.uuid.slice(3), v.name + ' · ' + (v.host || '')])
        : kind.value === 'hv-host' ? agents.map((a) => [a.host, a.host])
          : [...new Set(agents.map((a) => a.cluster).filter(Boolean))].map((c) => [c, c]);
      K.clear(ref).append(...opts.map(([v, l]) => h('option', { value: v, selected: preset && preset.ref && v.toLowerCase() === preset.ref.toLowerCase() }, l)));
    };
    kind.addEventListener('change', fill); fill();
    K.modal('Affecter un SLA (Hyper-V)', h('div', { class: 'form' },
      K.note('Priorité : VM, puis étiquette #kastel-<sla> dans les notes de la VM, puis hôte, puis cluster. Les nouvelles VM d\'un hôte ou d\'un cluster affecté sont protégées d\'office.', 'info'),
      h('div', { class: 'form-grid' }, K.field('Type', kind), K.field('Objet', ref), K.field('SLA', sla))), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        if (!ref.value) { K.toast('Choisir un objet.', 'error'); return true; }
        const lab = ref.options[ref.selectedIndex] ? ref.options[ref.selectedIndex].textContent : ref.value;
        await K.post('/api/v1/hyperv/assignments', { sla_id: sla.value || null, kind: kind.value, ref: ref.value, label: lab });
        K.toast('Affectation enregistrée.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'calendar-clock', tone: 'protect' });
  }

  /* ------------------------------------------------------------------ page */
  K.pages.hyperv = {
    title: 'Hyper-V',
    async render(el) {
      const [d, slas, assigns] = await Promise.all([K.get('/api/v1/hyperv/agents'), K.get('/api/v1/slas'), K.get('/api/v1/hyperv/assignments')]);
      const ags = d.agents;
      el.append(K.tabs(K.HV_TABS, 'hyperv'));
      el.append(K.pageHead(null, 'Les hôtes Hyper-V dont kastel sauvegarde les VM : un agent léger sur chaque hôte, sauvegarde incrémentale par RCT, points de contrôle de production (VSS dans l\'invité).',
        [K.can('admin') ? K.btn('Ajouter un hôte', addHost, 'btn-primary', {}, 'plus') : null],
        { stats: [[null, String(ags.length), 'hôtes'], [null, String(ags.filter((a) => a.online).length), 'en ligne'], [null, String(ags.reduce((n, a) => n + a.protected, 0)), 'VM protégées']] }));
      K.master(el, {
        search: false,
        groups: [{ key: 'a', title: 'Hôtes Hyper-V', icon: 'server', items: ags, id: (a) => a.id, cols: 3,
          empty: K.empty('server', 'Aucun hôte Hyper-V', 'Ajouter un hôte : télécharger l\'agent et l\'installer avec le jeton d\'enrôlement.', K.can('admin') ? [K.btn('Ajouter un hôte', addHost, 'btn-primary', {}, 'plus')] : null, true),
          row: (a) => ({ icon: 'server', tone: 'infra', name: a.host, sub: a.cluster ? K.t('cluster {c}', { c: a.cluster }) : (a.os || ''),
            cols: [['VM', String(a.vms)], ['Protégées', String(a.protected)], ['Agent', a.version || '—']],
            end: [a.online ? K.pill('en ligne', 'ok') : K.pill('hors ligne', 'danger')] }) }],
        detail(a) {
          const sw = (a.switches || []).map((s) => s.name + ' (' + K.t(SW_TYPE[s.type] || s.type) + ')').join(', ');
          return { icon: 'server', tone: 'infra', title: a.host, sub: a.os || '', status: [a.online ? K.pill('en ligne', 'ok') : K.pill('hors ligne', 'danger')],
            body: K.summary([['Système', [a.os, a.build].filter(Boolean).join(' · ') || '—'], ['Domaine', a.domain || '—'], ['Cluster', a.cluster || '—'],
              ['Volumes partagés de cluster', (a.csv || []).join(', ') || '—'], ['Version de l\'agent', a.version || '—'], ['Adresse de l\'agent', a.address || '—'],
              ['Dernier contact', a.last_seen ? K.ago(a.last_seen) : '—'], ['Inventaire', a.inventory_at ? K.ago(a.inventory_at) : '—'],
              ['Dossier des VM', a.vm_path ? h('span', { class: 'mono-sm' }, a.vm_path) : '—'], ['Dossier des disques', a.vhd_path ? h('span', { class: 'mono-sm' }, a.vhd_path) : '—'],
              ['Commutateurs', sw || '—'], ['Réseau des tests', a.test_switch || K.t('aucun (cartes non connectées)')],
              ['Processeurs logiques', a.logical_processors ? String(a.logical_processors) : '—'], ['Mémoire', a.memory ? K.bytes(a.memory) : '—'],
              ['VM inventoriées', String(a.vms)], ['VM protégées', String(a.protected)], ['Enrôlé le', K.date(a.created)]]),
            actions: [K.can('operator') ? K.btn('Actualiser l\'inventaire', async () => {
              const r = await K.post('/api/v1/hyperv/agents/' + enc(a.id) + '/refresh');
              K.toast(K.t('{n} VM, {p} protégées.', { n: r.vms, p: r.protected }), 'ok'); K.refresh();
            }, '', {}, 'refresh-cw') : null,
            K.can('admin') ? K.btn('Réseau des tests…', () => testSwitch(a), '', {}, 'network') : null,
            K.can('operator') ? K.btn('Affecter un SLA…', () => assignDlg(ags, slas, { kind: 'hv-host', ref: a.host }), '', {}, 'calendar-clock') : null,
            K.can('admin') ? K.btn('Retirer', () => K.confirmDanger('Retirer l\'hôte Hyper-V', 'Son jeton d\'agent est révoqué, son inventaire et ses affectations de SLA sont oubliés ; les points déjà sauvegardés restent dans les dépôts. Désinstaller ensuite l\'agent sur l\'hôte (kastel-hv-agent uninstall).', a.host, async (_, totp) => {
              await K.post('/api/v1/hyperv/agents/' + enc(a.id) + '/delete', { totp: totp || null }); K.toast('Hôte retiré.', 'ok'); K.refresh();
            }), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
      const tags = h('div', { class: 'btn-row' }, slas.map((s) => h('code', { class: 'mono-sm' }, '#kastel-' + s.name.toLowerCase().replace(/[^a-z0-9_+.-]/g, '-'))));
      el.append(K.card('Affectations de SLA', h('div', {},
        K.note('Une VM peut aussi recevoir son SLA par une étiquette dans ses notes (Hyper-V : Paramètres › Nom › Notes) :', 'info'), tags,
        K.table([
          { label: 'Type', render: (x) => K.t(KIND[x.kind] || x.kind) },
          { label: 'Objet', render: (x) => x.label },
          { label: 'SLA', key: 'sla_name' },
          { label: '', render: (x) => K.can('operator') ? K.btn('Modifier', () => assignDlg(ags, slas, x), 'btn-sm btn-ghost', {}, 'pencil') : null },
        ], assigns, { compact: true, empty: 'Aucune affectation : les VM sans étiquette ne sont pas protégées.' })),
      [K.can('operator') && ags.length ? K.btn('Affecter un SLA…', () => assignDlg(ags, slas), 'btn-primary', {}, 'plus') : null], 'calendar-clock'));
    }
  };

  /* ------------------------------------------------------------------ restauration d'un point Hyper-V */
  K.restoreHvVm = async function (p) {
    const ags = (await K.get('/api/v1/hyperv/agents')).agents;
    const origHost = p.vm.host;
    const name = K.input({ value: (p.vm_name || 'vm') + '-restauree', maxlength: 80 });
    const host = K.select([['', K.t('Hôte d\'origine') + (origHost ? ' (' + origHost + ')' : '')]].concat(ags.map((a) => [a.id, a.host + (a.online ? '' : ' · ' + K.t('hors ligne'))])), '');
    const dir = K.input({ autocomplete: 'off' });
    const defDir = h('code', { class: 'mono-sm' });
    const sw = K.select([], '');
    const cur = () => ags.find((a) => a.id === host.value) || ags.find((a) => origHost && a.host.toLowerCase() === origHost.toLowerCase());
    const fill = () => {
      const a = cur();
      defDir.textContent = (a && a.vm_path) || '—';
      K.clear(sw).append(h('option', { value: '' }, K.t('Commutateurs d\'origine')),
        ...((a && a.switches) || []).map((s) => h('option', { value: s.name }, s.name + ' · ' + K.t(SW_TYPE[s.type] || s.type))));
    };
    host.addEventListener('change', fill); fill();
    const pw = K.check('Démarrer la VM après la restauration', false);
    const mac = K.check('Garder les adresses MAC d\'origine', false, {}, 'Seulement si la VM d\'origine n\'existe plus (sinon conflit d\'adresse).');
    const conn = K.select([['', K.t('Automatique : non connectées si la VM d\'origine existe encore')], ['1', K.t('Connectées')], ['0', K.t('Non connectées')]], '');
    const ha = K.check('Rendre la VM hautement disponible (rôle de cluster)', false, {}, 'Hôte membre d\'un cluster de basculement, dossier sur un volume partagé (C:\\ClusterStorage\\…).');
    const disks = (p.disks || []).reduce((s, d) => s + (d.capacity || 0), 0);
    K.modal('Restaurer la VM (Hyper-V)', h('div', { class: 'form' },
      K.summary([['Point', p.id], ['VM', p.vm_name], ['Créé le', K.date(p.created)], ['Disques', K.plural((p.disks || []).length, 'disque') + ' · ' + K.bytes(disks)],
        ['Vérification', K.verifState(p.verified)]]),
      K.field('Nom de la nouvelle VM', name, 'La VM d\'origine n\'est jamais écrasée.'),
      h('div', { class: 'form-grid' }, K.field('Hôte Hyper-V', host), K.field('Dossier de destination', dir, h('span', {}, 'Vide : dossier des VM de l\'hôte :', ' ', defDir, ' · ', 'La VM est créée dans un sous-dossier à son nom.')),
        K.field('Commutateur des cartes', sw), K.field('Cartes réseau', conn)),
      pw.el, mac.el, ha.el), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        const r = await K.post('/api/v1/hyperv/points/' + enc(p.id) + '/restore', { name: name.value.trim(), agent: host.value || null, dest_dir: dir.value.trim() || null,
          switch: sw.value || null, power_on: pw.input.checked, keep_mac: mac.input.checked, connect_nics: conn.value === '' ? null : conn.value === '1', cluster_ha: ha.input.checked });
        K.watchSession(r.session, K.t('Restauration de {n}', { n: name.value.trim() }), { icon: 'rotate-ccw' });
      } }], { wide: true, icon: 'rotate-ccw', tone: 'restore' });
  };
})();
