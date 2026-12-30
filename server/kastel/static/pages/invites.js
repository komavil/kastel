/* kastel — identifiants invités par VM (0.6.4) : un compte par VM ou par groupe explicite de VM, avec ses usages
   (scripts pré/post, état des writers VSS, journaux SQL Server, changement d'adresse à la reprise). Page
   Infrastructure › Hyperviseurs › Comptes invités (liste, création, modification, VM liées, test dans chaque VM liée, suppression) et
   bloc « Identifiant invité » du panneau d'une VM (lier, délier, tester, compte partagé du SLA).
   Les mots de passe ne sont jamais relus : le serveur ne renvoie que « password_set ». */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  K.USAGES = [['scripts', 'Scripts pré et post', 'scripts avant et après le snapshot'],
    ['vss', 'Writers VSS', 'état des writers VSS (Windows)'],
    ['sql', 'Journaux SQL Server', 'sauvegarde et restauration des journaux SQL'],
    ['reip', 'Changement d\'adresse', 'nouvelle adresse IP à la reprise'],
    ['ad', 'Contrôleur de domaine', 'lecture seule : inventaire et contrôles AD, anti-retour USN, auteur d\'un changement ; compte sans groupe d\'administration (Event Log Readers + ouverture de session sur les DC)'],
    ['ad-reprise', 'Reprise de forêt (DC restaurés)', 'étapes du test de reprise de forêt, seulement sur les copies de DC restaurées par kastel en réseau isolé ; administrateur de l\'entreprise ; jamais fourni par le compte partagé du SLA']];
  K.usageLabel = (u) => K.t((K.USAGES.find((x) => x[0] === u) || [u, u])[1]);
  K.SYS_LABEL = { windows: 'Windows', linux: 'Linux' };
  /* Système d'une VM d'après son guestId vCenter (win… = Windows), comme comptes_invites.systeme_de. */
  K.vmSystem = (guestOs) => { const g = String(guestOs || '').toLowerCase(); return g ? (g.startsWith('win') ? 'windows' : 'linux') : null; };
  K.sharedPill = (n) => n > 1 ? K.pill(K.t('partagé par {n} VM', { n }), 'warn', 'users') : n === 1 ? K.pill('propre à la VM', 'ok', 'user-check') : K.pill('aucune VM', 'off');
  K.lastTest = (at, ok, detail) => at ? h('span', { class: 'gc-test', title: detail ? K.t(detail) : '' }, K.pill(ok ? 'réussi' : 'échec', ok ? 'ok' : 'danger'), h('span', { class: 'muted' }, ' ', K.ago(at)))
    : K.pill('jamais testé', 'off');
  const usagePills = (us) => h('span', { class: 'gc-usages' }, (us || []).map((u) => K.badge(K.usageLabel(u))));

  /* Aide de la page et de la fenêtre : pourquoi un compte par VM, quel compte choisir. */
  const aide = () => K.note(h('div', { class: 'gc-aide' },
    h('div', {}, h('strong', {}, K.t('Un identifiant par VM : un invité compromis ne peut pas rejouer son compte sur les autres VM.'))),
    h('ul', {},
      h('li', {}, K.t('Compte local dédié à kastel dans chaque VM, mot de passe propre ; jamais un compte de domaine privilégié (administrateur du domaine, compte de service partagé).')),
      h('li', {}, K.t('Usage « Journaux SQL Server » : administrateur de la VM et membre du rôle sysadmin de chaque instance.')),
      h('li', {}, K.t('Le compte n\'est envoyé qu\'aux VM liées, par les VMware Tools, pour les usages cochés seulement.')))), 'info');

  /* ------------------------------------------------------------------ fenêtre de création / modification */
  K.editGuestCred = async function (c, opts = {}) {
    const vms = (await K.get('/api/v1/vms')).filter((v) => !/^(pve|hv)-/.test(v.uuid));
    const v = Object.assign({ name: '', os_kind: opts.os_kind || 'windows', username: '', usages: ['scripts', 'vss', 'sql', 'reip'], description: '', vms: [] }, c || {});
    const choisies = new Set((v.vms || []).map((x) => x.uuid).concat(opts.vm_uuids || []));
    const name = K.input({ value: v.name, maxlength: 63, autocomplete: 'off', placeholder: 'sql-01-kastel' });
    const sys = K.select([['windows', 'Windows'], ['linux', 'Linux']], v.os_kind, { disabled: !!(c && c.vms.length) });
    const user = K.input({ value: v.username, maxlength: 104, autocomplete: 'off', spellcheck: 'false', placeholder: '.\\svc-kastel' });
    const pw = K.input({ type: 'password', maxlength: 500, autocomplete: 'new-password', placeholder: c ? K.t('laisser vide pour ne pas changer') : '' });
    const desc = K.input({ value: v.description || '', maxlength: 200 });
    const us = K.USAGES.map(([k, l, hint]) => ({ k, ...K.check(l, (v.usages || []).includes(k), { value: k }, hint) }));
    const filt = K.input({ type: 'search', 'aria-label': 'Rechercher une VM', placeholder: 'Rechercher une VM' });
    const pick = h('div', { class: 'pick gc-pick' });
    const compte = h('div', { class: 'gc-count' });
    const avert = h('div');
    const drawCount = () => {
      const n = choisies.size;
      K.clear(compte).append(h('span', { class: 'muted' }, K.t('{n} VM liée(s)', { n })), ' ', K.sharedPill(n));
      K.add(K.clear(avert), n > 1 ? K.note(h('strong', {}, K.t('Groupe explicite : ce compte est partagé par {n} VM. Un invité compromis peut le lire et le rejouer sur les autres VM du groupe.', { n })), 'warn') : null);
    };
    const drawPick = () => {
      const f = filt.value.trim().toLowerCase();
      const liste = vms.filter((x) => K.vmSystem(x.guest_os) === sys.value || choisies.has(x.uuid))
        .filter((x) => !f || x.name.toLowerCase().includes(f) || choisies.has(x.uuid))
        .sort((a, b) => (choisies.has(b.uuid) - choisies.has(a.uuid)) || a.name.localeCompare(b.name)).slice(0, 400);
      K.add(K.clear(pick), liste.map((x) => h('label', {},
        h('input', { type: 'checkbox', value: x.uuid, checked: choisies.has(x.uuid),
          onchange: (e) => { if (e.target.checked) choisies.add(x.uuid); else choisies.delete(x.uuid); drawCount(); } }),
        K.icon('monitor', 'ico-sm'), x.name, h('span', { class: 'sub' }, x.sla_name ? K.t('SLA {s}', { s: x.sla_name }) : (x.guest_os || '')))));
      if (!liste.length) pick.append(h('p', { class: 'muted' }, K.t('Aucune VM {s} dans l\'inventaire.', { s: K.SYS_LABEL[sys.value] })));
    };
    filt.addEventListener('input', drawPick);
    sys.addEventListener('change', () => { for (const u of [...choisies]) { const x = vms.find((y) => y.uuid === u); if (x && K.vmSystem(x.guest_os) !== sys.value) choisies.delete(u); } drawPick(); drawCount(); });
    drawPick(); drawCount();
    const m = K.modal(c ? K.t('Modifier l\'identifiant {n}', { n: c.name }) : 'Nouvel identifiant invité', h('div', { class: 'form' },
      aide(),
      h('div', { class: 'form-grid' }, K.field('Nom', name, 'Repère dans kastel (ex. nom de la VM).'), K.field('Système', sys, c && c.vms.length ? 'Délier d\'abord les VM pour changer de système.' : null)),
      h('div', { class: 'form-grid' }, K.field('Compte', user, sys.value === 'windows' ? 'Compte local : .\\nom ou NOM-VM\\nom.' : null),
        K.field('Mot de passe', pw, c ? (c.password_set ? 'Écriture seule : jamais réaffiché. Laisser vide pour ne pas changer.' : 'Aucun mot de passe enregistré.') : 'Écriture seule : chiffré, jamais réaffiché.')),
      h('div', { class: 'label-upper' }, 'Usages permis'),
      h('div', { class: 'gc-usage-grid' }, us.map((x) => x.el)),
      K.field('Description (facultatif)', desc),
      h('div', { class: 'label-upper' }, 'VM liées'),
      h('div', { class: 'search' }, K.icon('search'), filt), pick, compte, avert), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: c ? 'Enregistrer' : 'Créer', kind: 'btn-primary', icon: 'save', action: async () => {
        const usages = us.filter((x) => x.input.checked).map((x) => x.k);
        if (!usages.length) { K.toast('Cocher au moins un usage.', 'error'); return true; }
        if (!c && !pw.value) { K.toast('Saisir le mot de passe du compte.', 'error'); return true; }
        const body = { name: name.value.trim(), os_kind: sys.value, username: user.value.trim(), usages, description: desc.value.trim(), vm_uuids: [...choisies] };
        if (pw.value) body.password = pw.value;
        if (c) await K.put('/api/v1/guest-credentials/' + enc(c.id), body); else await K.post('/api/v1/guest-credentials', body);
        K.toast(c ? 'Identifiant enregistré.' : 'Identifiant créé.', 'ok');
        if (opts.after) opts.after(); else K.refresh();
      } }], { wide: true, icon: 'key-round', tone: 'infra' });
    m.box.classList.add('modal-gc');
    return m;
  };

  /* ------------------------------------------------------------------ test dans une VM liée */
  K.testGuestCred = async function (cid, vmUuid, vmName, after) {
    const r = await K.post('/api/v1/guest-credentials/' + enc(cid) + '/test', { vm_uuid: vmUuid });
    K.toast(h('span', {}, h('b', {}, r.vm || vmName), ' : ', K.t(r.detail)), r.ok ? 'ok' : 'error', r.ok ? 5000 : 9000);
    if (after) after(r);
    return r;
  };
  function testModal(c) {
    const liste = h('div', { class: 'gc-tests' });
    const draw = (res = {}) => K.add(K.clear(liste), c.vms.length ? c.vms.map((x) => h('div', { class: 'gc-test-row' },
      K.icon('monitor', 'ico-sm'), h('b', {}, x.name || x.uuid), x.known ? null : K.pill('hors inventaire', 'warn'),
      h('span', { class: 'gc-test-res' }, res[x.uuid] ? [K.pill(res[x.uuid].ok ? 'réussi' : 'échec', res[x.uuid].ok ? 'ok' : 'danger'), h('span', { class: 'muted' }, ' ', K.t(res[x.uuid].detail))] : null),
      x.known ? K.btn('Tester', async () => { const r = await K.testGuestCred(c.id, x.uuid, x.name); res[x.uuid] = r; draw(res); }, 'btn-sm', {}, 'badge-check') : null))
      : h('p', { class: 'muted' }, 'Aucune VM liée : le test se fait dans une VM liée seulement.'));
    draw();
    K.modal(K.t('Tester {n}', { n: c.name }), h('div', { class: 'form' },
      K.note('Le compte est vérifié dans la VM par les VMware Tools (VM allumée), sans exécuter de programme. Il n\'est jamais essayé sur une VM qui ne lui est pas liée.', 'info'),
      liste), [{ label: 'Fermer', kind: 'btn-ghost', action: () => K.refresh() }], { icon: 'badge-check', tone: 'infra', onClose: () => K.refresh() });
  }

  /* Confirmation d'une suppression : nom recopié (pas de ré-authentification : l'API ne la demande pas). */
  K.confirmName = function (title, message, name, onok, label = 'Supprimer') {
    const inp = K.input({ autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Nom à recopier' });
    K.modal(title, h('div', { class: 'form' }, K.note(message, 'danger'), K.field(h('span', {}, K.t('Saisir '), h('code', {}, name), K.t(' pour confirmer')), inp)), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label, kind: 'btn-danger-fill', icon: 'trash-2', action: async () => {
        if (inp.value !== name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
        await onok();
      } }], { icon: 'triangle-alert', tone: 'danger' });
  };

  function supprimer(c) {
    const n = c.vms.length;
    K.confirmName('Supprimer l\'identifiant invité', h('div', {},
      h('strong', {}, K.t('L\'identifiant {c} et son mot de passe seront effacés.', { c: c.name })), ' ',
      n ? K.t('{n} VM n\'auront plus de compte invité {s} (sauf compte partagé de leur SLA) : leurs scripts, writers VSS, journaux SQL ou changements d\'adresse échoueront.', { n, s: K.SYS_LABEL[c.os_kind] }) : K.t('Aucune VM liée.')),
    c.name, async () => { await K.del('/api/v1/guest-credentials/' + enc(c.id)); K.toast('Identifiant supprimé.', 'ok'); K.refresh(); });
  }

  /* ------------------------------------------------------------------ page Infrastructure › Hyperviseurs › Comptes invités */
  K.pages['comptes-invites'] = {
    title: 'Comptes invités',
    async render(el) {
      const creds = await K.get('/api/v1/guest-credentials');
      const vmsLiees = new Set(creds.flatMap((c) => c.vms.map((x) => x.uuid)));
      const admin = K.can('admin');
      el.append(K.pageHead(null, 'Les comptes que kastel envoie dans les VM par les VMware Tools : un identifiant par VM, ou par groupe explicite de VM, avec ses usages.',
        [admin ? K.btn('Nouvel identifiant', () => K.editGuestCred(null), 'btn-primary', {}, 'plus') : null],
        { stats: [[null, String(creds.length), 'identifiants'], [null, String(vmsLiees.size), 'VM liées'], [null, String(creds.filter((c) => c.shared).length), 'partagés'],
          [null, String(creds.filter((c) => c.last_test && !c.last_test_ok).length), 'test en échec']] }));
      el.append(K.tabs(K.HV_TABS, 'comptes-invites'), aide());
      if (!creds.length) {
        el.append(K.empty('key-round', 'Aucun identifiant invité', 'Sans identifiant, une VM n\'utilise que le compte partagé de son SLA (s\'il existe). Créer un identifiant par VM : un compte local dédié, jamais un compte de domaine privilégié.',
          admin ? [K.btn('Nouvel identifiant', () => K.editGuestCred(null), 'btn-primary', {}, 'plus')] : null));
        return;
      }
      const filt = K.input({ type: 'search', 'aria-label': 'Filtrer la liste', placeholder: 'Filtrer (nom, compte, VM)' });
      let sys = 'all';
      const chips = h('div', { class: 'chips' }, [['all', 'Tout'], ['windows', 'Windows'], ['linux', 'Linux'], ['shared', 'Partagés']].map(([k, l]) =>
        h('button', { type: 'button', class: 'chip' + (k === sys ? ' on' : ''), dataset: { k }, onclick: (e) => { sys = k; chips.querySelectorAll('.chip').forEach((x) => x.classList.toggle('on', x === e.currentTarget)); draw(); } }, l)));
      const zone = h('div');
      const vmsCell = (c) => {
        if (!c.vms.length) return h('span', { class: 'muted' }, K.t('aucune'));
        const noms = c.vms.map((x) => x.name || x.uuid);
        return h('span', { class: 'gc-vms', title: noms.join(', ') }, noms.slice(0, 3).join(', '), noms.length > 3 ? h('span', { class: 'muted' }, ' ' + K.t('+{n} autres', { n: noms.length - 3 })) : null);
      };
      const draw = () => {
        const f = filt.value.trim().toLowerCase();
        const rows = creds.filter((c) => (sys === 'all' || (sys === 'shared' ? c.shared : c.os_kind === sys))
          && (!f || [c.name, c.username, c.description, ...c.vms.map((x) => x.name)].join(' ').toLowerCase().includes(f)));
        K.clear(zone).append(K.table([
          { label: 'Nom', render: (c) => h('div', { class: 'gc-name' }, h('b', {}, c.name), c.description ? h('div', { class: 'muted' }, document.createTextNode(c.description)) : null) },
          { label: 'Système', render: (c) => K.SYS_LABEL[c.os_kind] || c.os_kind },
          { label: 'Compte', render: (c) => h('span', {}, h('code', {}, document.createTextNode(c.username)), c.password_set ? null : [' ', K.pill('sans mot de passe', 'danger')]) },
          { label: 'Usages', render: (c) => usagePills(c.usages) },
          { label: 'VM liées', render: (c) => h('div', { class: 'gc-vms-cell' }, vmsCell(c), K.sharedPill(c.vms.length)) },
          { label: 'Dernier test', render: (c) => K.lastTest(c.last_test, c.last_test_ok, c.last_test_detail) },
          { label: '', cls: 'actions', render: (c) => h('div', { class: 'btn-row' },
            K.btn('Tester…', () => testModal(c), 'btn-sm', {}, 'badge-check'),
            admin ? K.btn('Modifier', () => K.editGuestCred(c), 'btn-sm', {}, 'pencil') : null,
            admin ? K.btn(null, () => supprimer(c), 'btn-sm btn-danger btn-icon', { 'aria-label': K.t('Supprimer {n}', { n: c.name }), title: K.t('Supprimer {n}', { n: c.name }) }, 'trash-2') : null) },
        ], rows, { empty: 'Aucun identifiant ne correspond au filtre.' }));
      };
      filt.addEventListener('input', draw);
      el.append(h('div', { class: 'toolbar' }, h('div', { class: 'search' }, K.icon('search'), filt), chips, h('div', { class: 'tb-spacer' })), zone);
      draw();
    }
  };

  /* ------------------------------------------------------------------ bloc « Identifiant invité » du panneau d'une VM */
  function lier(vm, kind, d, after) {
    return K.get('/api/v1/guest-credentials').then((all) => {
      const ok = all.filter((c) => c.os_kind === kind);
      const sel = K.select([['', K.t('— choisir —')]].concat(ok.map((c) => [c.id, document.createTextNode(c.name + ' · ' + c.username + (c.vms.length ? ' · ' + K.t('{n} VM', { n: c.vms.length }) : ''))])), d[kind] ? d[kind].id : '');
      const info = h('div');
      sel.addEventListener('change', () => {
        const c = ok.find((x) => x.id === sel.value);
        K.add(K.clear(info), c && c.vms.filter((x) => x.uuid !== vm.uuid).length ? K.note(h('strong', {}, K.t('Cet identifiant sert déjà {n} autre(s) VM : il deviendra partagé par {m} VM (groupe explicite).', { n: c.vms.filter((x) => x.uuid !== vm.uuid).length, m: c.vms.filter((x) => x.uuid !== vm.uuid).length + 1 })), 'warn') : null);
      });
      K.modal(K.t('Identifiant {s} de {v}', { s: K.SYS_LABEL[kind], v: vm.name }), h('div', { class: 'form' },
        ok.length ? K.field('Identifiant', sel) : K.note(K.t('Aucun identifiant {s} : en créer un pour cette VM.', { s: K.SYS_LABEL[kind] }), 'info'), info,
        K.note('Le plus sûr : un identifiant propre à cette VM (compte local dédié).', 'info')), [
        { label: 'Nouvel identifiant pour cette VM…', kind: 'btn-ghost left', icon: 'plus', action: () => { K.editGuestCred(null, { os_kind: kind, vm_uuids: [vm.uuid], after }); } },
        { label: 'Annuler', kind: 'btn-ghost' },
        ok.length ? { label: 'Lier', kind: 'btn-primary', icon: 'link', action: async () => {
          if (!sel.value) { K.toast('Choisir un identifiant.', 'error'); return true; }
          await K.put('/api/v1/vms/' + enc(vm.uuid) + '/guest-credentials', { os_kind: kind, credential_id: sel.value });
          K.toast('Identifiant lié.', 'ok'); after();
        } } : null].filter(Boolean), { icon: 'key-round', tone: 'infra' });
    });
  }

  K.guestCredVmBlock = function (vm) {
    const box = h('div', { class: 'gc-vm' }, K.loading());
    if (/^(pve|hv)-/.test(vm.uuid)) return null;   // Proxmox VE, Hyper-V : pas d'opération invitée par compte
    if (!K.can('operator')) return null;
    const draw = async () => {
      let d;
      try { d = await K.get('/api/v1/vms/' + enc(vm.uuid) + '/guest-credentials'); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); return; }
      const kinds = d.system ? [d.system] : ['windows', 'linux'];
      K.add(K.clear(box), kinds.map((k) => {
        const c = d[k];
        const head = h('div', { class: 'gc-vm-head' }, h('b', {}, K.SYS_LABEL[k]),
          c ? K.sharedPill(c.vm_count) : d.sla_shared && d.sla_shared[k] ? K.pill('compte partagé du SLA', 'warn', 'users') : K.pill('aucun identifiant', 'off'));
        const body = c ? K.summary([['Identifiant lié', h('span', {}, h('b', {}, c.name), ' · ', h('code', {}, document.createTextNode(c.username)), c.password_set ? null : [' ', K.pill('sans mot de passe', 'danger')])],
          ['Usages', usagePills(c.usages)], ['Dernier test', K.lastTest(c.last_test, c.last_test_ok, c.last_test_detail)]])
          : d.sla_shared && d.sla_shared[k] ? K.note(h('div', {}, h('strong', {}, K.t('Cette VM utilise le compte partagé de son SLA.')), ' ', K.t('Un invité compromis peut le lire et le rejouer sur les autres VM du SLA : lier un identifiant propre à la VM.')), 'warn')
            : h('p', { class: 'muted' }, K.t('Aucun compte envoyé à la VM : scripts, writers VSS, journaux SQL et changement d\'adresse sans compte invité.'));
        const acts = h('div', { class: 'btn-row' },
          c ? K.btn('Tester', () => K.testGuestCred(c.id, vm.uuid, vm.name, draw), 'btn-sm', {}, 'badge-check') : null,
          K.can('admin') ? K.btn(c ? 'Changer…' : 'Lier…', () => lier(vm, k, d, draw), 'btn-sm', {}, 'link') : null,
          K.can('admin') && c ? K.btn('Délier', () => K.modal(K.t('Délier {c} de {v}', { c: c.name, v: vm.name }), K.note(K.t('La VM n\'aura plus d\'identifiant {s} propre ; l\'identifiant reste dans Comptes invités pour ses autres VM.', { s: K.SYS_LABEL[k] }), 'warn'), [
            { label: 'Annuler', kind: 'btn-ghost' },
            { label: 'Délier', kind: 'btn-danger-fill', icon: 'unlink', action: async () => { await K.put('/api/v1/vms/' + enc(vm.uuid) + '/guest-credentials', { os_kind: k, credential_id: null }); K.toast('Identifiant délié.', 'ok'); draw(); } }],
          { icon: 'unlink', tone: 'danger' }), 'btn-sm btn-ghost', {}, 'unlink') : null);
        return h('div', { class: 'gc-vm-sys' }, head, body, acts);
      }));
    };
    draw();
    return box;
  };
})();
