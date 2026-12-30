/* kastel — journaux SQL Server sauvegardés par kastel (0.6.4) : bloc « SQL Server » du panneau d'une VM (bases,
   décision et raison, dernier journal, RPO SQL, heures restaurables, sauvegarde immédiate, restauration à une heure
   précise avec aperçu) et onglet Reprise › Journaux SQL (VM dont le SLA sauvegarde les journaux).
   Heures : saisies et affichées dans le fuseau du navigateur, envoyées en époque UTC (secondes). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const DEC = { journal: ['journal', 'ok', 'database'], base: ['base complète', 'info', 'database-zap'], aucune: ['non sauvegardée', 'off', 'circle-minus'] };
  const FOREIGN = 'Journaux sauvegardés par un autre outil : kastel ne les sauvegarde pas pour cette base (sinon la chaîne de l\'autre outil serait cassée)';

  /* Date et heure dans le fuseau du navigateur (la restauration se saisit à l'heure du navigateur). */
  K.tz = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; } };
  K.localDate = (ts) => ts ? new Date(ts * 1000).toLocaleString(K.locale(), { dateStyle: 'short', timeStyle: 'medium' }) : '—';
  const dtLocal = (ts) => { const d = new Date(ts * 1000); const p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
  /* RPO SQL coloré par rapport à la fréquence des journaux (vert ≤ 1 période, orange ≤ 2, rouge au-delà). */
  K.rpoSql = (s, minutes) => {
    if (s === null || s === undefined) return K.pill('aucun journal', 'off');
    const p = minutes ? s / (minutes * 60) : 0;
    return K.pill(K.span(s), !minutes || p <= 1.1 ? 'ok' : p <= 2 ? 'warn' : 'danger', 'clock');
  };
  const decPill = (b) => { const [l, k, i] = DEC[b.decision] || [b.decision || '—', 'off']; return K.pill(l, b.foreign_tool ? 'warn' : k, b.foreign_tool ? 'triangle-alert' : i); };
  const fenetres = (b) => (b.windows || []).length ? h('ul', { class: 'sql-wins' }, b.windows.slice(-4).reverse().map((w) =>
    h('li', {}, K.icon('history', 'ico-sm'), K.localDate(w.from), ' → ', K.localDate(w.to)))) : h('span', { class: 'muted' }, K.t('aucune heure restaurable'));

  /* ------------------------------------------------------------------ restauration à une heure précise */
  K.sqlRestore = async function (vm, etat, preset) {
    const bases = etat.databases.filter((b) => (b.windows || []).length);
    if (!bases.length) { K.toast('Aucune base restaurable : il faut au moins une base complète kastel.', 'warn'); return; }
    const key = (b) => b.instance + '/' + b.database;
    const base = K.select(bases.map((b) => [key(b), (b.instance === 'MSSQLSERVER' ? '' : b.instance + ' / ') + b.database]), preset ? key(preset) : key(bases[0]));
    const cur = () => bases.find((b) => key(b) === base.value);
    const at = K.input({ type: 'datetime-local', step: 1, 'aria-label': 'Date et heure' });
    const wins = h('div', { class: 'sql-wins-box' });
    const mode = K.choices([
      { value: 'new', icon: 'plus', title: K.t('Nouvelle base'), text: K.t('à côté de l\'originale, qui reste en ligne'), tone: 'restore' },
      { value: 'replace', icon: 'triangle-alert', title: K.t('Remplacer la base'), text: K.can('admin') ? K.t('la base d\'origine est écrasée') : K.t('administrateur seulement'), tone: 'danger', disabled: !K.can('admin') }], 'new', () => { drawMode(); invalide(); });
    const nom = K.input({ maxlength: 100, autocomplete: 'off', spellcheck: 'false' });
    const confirm = K.input({ maxlength: 128, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Nom de la base à recopier' });
    const ra = K.reauthField();
    const vms = (await K.get('/api/v1/vms')).filter((x) => !/^(pve|hv)-/.test(x.uuid) && K.vmSystem(x.guest_os) === 'windows');
    const cible = K.select(vms.map((x) => [x.uuid, x.name]), vm.uuid);
    const inst = K.input({ maxlength: 16, autocomplete: 'off', placeholder: 'MSSQLSERVER' });
    const zoneMode = h('div', { class: 'form' });
    const apercu = h('div', { class: 'sql-plan' });
    let plan = null;
    const nomDefaut = () => { const b = cur(); const d = at.value ? at.value.replace(/[-:]/g, '').replace('T', '_').slice(0, 13) : ''; return b.database + '_' + (d || 'restauree'); };
    const drawWins = () => {
      const b = cur();
      K.clear(wins).append(h('div', { class: 'label-upper' }, 'Heures restaurables'), fenetres(b));
      const last = b.windows[b.windows.length - 1];
      at.min = dtLocal(b.windows[0].from); at.max = dtLocal(last.to);
      if (!at.value || at.value < at.min || at.value > at.max) at.value = dtLocal(last.to);
      if (!nom.dataset.touche) nom.value = nomDefaut();
    };
    const drawMode = () => {
      const b = cur();
      K.add(K.clear(zoneMode), mode.val() === 'new'
        ? [K.field('Nom de la nouvelle base', nom, 'Lettres, chiffres, espace, _ . - (100 caractères).'),
          // autre VM : administrateur seulement (l'API refuse sinon) ; autre instance de la même VM : opérateur
          K.advanced('Autre VM ou instance cible', h('div', { class: 'form-grid' },
            K.can('admin') ? K.field('VM cible', cible, 'Une autre VM : administrateur seulement.') : null, K.field('Instance cible', inst, 'Vide : la même instance.')))]
        : [K.note(h('div', {}, h('strong', {}, K.t('Remplacement : la base {b} est écrasée par son état à l\'heure choisie ; les transactions postérieures sont perdues.', { b: b.database })), ' ',
          K.t('La base sera indisponible pendant la restauration. kastel sauvegarde d\'abord un dernier journal : rien n\'est perdu jusqu\'à cette minute.')), 'danger'),
        K.field(h('span', {}, K.t('Saisir '), h('code', {}, b.database), K.t(' pour confirmer')), confirm),
        K.me && (K.me.source === 'local' || K.me.source === 'ad') ? ra.field : null]);
    };
    const invalide = () => { plan = null; K.clear(apercu); if (btnOk) btnOk.disabled = true; };
    const corps = () => {
      const b = cur();
      const t = Math.floor(new Date(at.value).getTime() / 1000);
      const o = { vm_uuid: vm.uuid, instance: b.instance, database: b.database, at: t, replace: mode.val() === 'replace' };
      if (!o.replace) { o.new_name = nom.value.trim(); if (cible.value !== vm.uuid) o.target_vm_uuid = cible.value; if (inst.value.trim()) o.target_instance = inst.value.trim(); }
      return o;
    };
    base.addEventListener('change', () => { nom.dataset.touche = ''; drawWins(); drawMode(); invalide(); });
    at.addEventListener('change', () => { if (!nom.dataset.touche) nom.value = nomDefaut(); invalide(); });
    nom.addEventListener('input', () => { nom.dataset.touche = '1'; invalide(); });
    [cible, inst].forEach((x) => x.addEventListener('change', invalide));
    drawWins(); drawMode();
    let btnOk = null;
    const m = K.modal(K.t('Restaurer une base de {v} à une heure précise', { v: vm.name }), h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('Base', base), K.field('Date et heure', at, K.t('Heure de votre navigateur ({z}), envoyée en UTC.', { z: K.tz() || 'local' }))),
      wins, h('div', { class: 'label-upper' }, 'Restaurer en'), mode, zoneMode,
      h('div', { class: 'btn-row' }, K.btn('Aperçu', async () => {
        if (!at.value) { K.toast('Choisir la date et l\'heure.', 'error'); return; }
        const o = corps();
        const r = await K.post('/api/v1/sql/restore/plan', o);
        plan = o;
        K.clear(apercu).append(h('div', { class: 'label-upper' }, 'Aperçu avant validation'), K.summary([
          ['Base complète de départ', K.localDate(r.base_finished)], ['Journaux rejoués', String(r.logs)],
          ['Arrêt à (heure du serveur SQL)', r.stopat_local ? r.stopat_local.replace('T', ' ') : K.t('fin de la base complète')], ['Volume lu dans le dépôt', K.bytes(r.bytes)],
          ['Base restaurée', h('span', {}, h('code', {}, r.target), r.replace ? [' ', K.pill('remplacée', 'danger')] : [' ', K.pill('nouvelle', 'ok')])]]));
        btnOk.disabled = false;
      }, '', {}, 'eye')), apercu), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        if (!plan) { K.toast('Afficher l\'aperçu avant de restaurer.', 'error'); return true; }
        const o = corps();
        if (JSON.stringify(o) !== JSON.stringify(plan)) { invalide(); K.toast('Les réglages ont changé : afficher à nouveau l\'aperçu.', 'error'); return true; }
        if (o.replace) {
          if (confirm.value !== o.database) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
          o.confirm = confirm.value;
          o.totp = K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim();
        }
        const r = await K.post('/api/v1/sql/restore', o);
        K.watchSession(r.session, K.t('Restauration SQL de {b}', { b: o.database }), { icon: 'database-zap' });
      } }], { wide: true, icon: 'database-zap', tone: 'restore' });
    btnOk = m.foot.querySelector('.btn-primary');
    btnOk.disabled = true;
    return m;
  };

  K.sqlRun = async function (vm, after) {
    const r = await K.post('/api/v1/sql/vms/' + enc(vm.uuid) + '/run');
    K.watchSession(r.session, K.t('Journaux SQL de {v}', { v: vm.name }), { icon: 'database', onDone: () => { if (after) after(); } });
  };

  /* ------------------------------------------------------------------ bloc « SQL Server » du panneau d'une VM */
  K.sqlVmBlock = function (vm, opts = {}) {
    if (/^(pve|hv)-/.test(vm.uuid)) return null;
    const box = h('div', { class: 'sql-vm' }, K.loading());
    const draw = async () => {
      let e;
      try { e = await K.get('/api/v1/sql/vms/' + enc(vm.uuid)); } catch (er) { K.clear(box).append(K.note(er.detail || er.message, 'danger')); return; }
      if (!e.enabled && !e.databases.length) {
        if (opts.hideIfOff) { box.remove(); return; }
        K.clear(box).append(h('p', { class: 'muted' }, K.t('Journaux SQL non sauvegardés par kastel : à activer dans le SLA de la VM (ou niveau Gold / Platinum).')));
        return;
      }
      K.add(K.clear(box),
        h('div', { class: 'btn-row' }, e.enabled ? K.pill(K.t('journaux toutes les {m} min', { m: e.minutes }), 'ok', 'database') : K.pill('désactivé dans le SLA', 'off'),
          e.server ? h('span', { class: 'muted' }, e.server) : null),
        K.summary([['Conservation', K.t('{d} jours', { d: e.retention_days })], ['Base complète native', K.t('tous les {d} j', { d: e.base_every_days })],
          ['Dernier passage', e.last_run ? h('span', {}, e.last_ok ? K.pill('réussi', 'ok') : K.pill('échec', 'danger'), ' ', h('span', { class: 'muted' }, K.ago(e.last_run))) : K.t('jamais')],
          e.last_error ? ['Dernière erreur', h('span', { class: 'txt-danger' }, K.t(e.last_error))] : null]),
        e.databases.length ? e.databases.map((b) => h('div', { class: 'sql-db' },
          h('div', { class: 'sql-db-head' }, K.icon('database', 'ico-sm'), h('b', {}, b.database), b.instance !== 'MSSQLSERVER' ? h('span', { class: 'muted' }, b.instance) : null, decPill(b)),
          b.foreign_tool ? K.note(h('div', {}, h('strong', {}, K.t(FOREIGN)), h('div', { class: 'muted' }, K.t('Outil relevé : {o}', { o: b.foreign_tool }))), 'warn')
            : b.reason && b.reason !== b.decision ? h('div', { class: 'muted sql-reason' }, K.t(b.reason)) : null,
          K.summary([['Mode de récupération', b.recovery || '—'], ['Dernier journal', b.last_log ? K.localDate(b.last_log) : '—'], ['RPO SQL', K.rpoSql(b.rpo_s, e.minutes)],
            ['Volume', K.bytes(b.bytes) + ' · ' + K.plural(b.backups, 'sauvegarde')]]),
          h('div', {}, h('div', { class: 'label-upper' }, 'Heures restaurables'), fenetres(b)),
          b.last_error ? K.note(K.t(b.last_error), 'danger') : null,
          K.can('operator') && (b.windows || []).length ? h('div', { class: 'btn-row' }, K.btn('Restaurer à une heure précise…', () => K.sqlRestore(vm, e, b), 'btn-sm', {}, 'history')) : null))
          : h('p', { class: 'muted' }, K.t('Aucune base relevée : l\'inventaire SQL se fait au premier passage.')),
        K.can('operator') && e.enabled ? h('div', { class: 'btn-row' }, K.btn('Sauvegarder les journaux maintenant', () => K.sqlRun(vm, draw), 'btn-sm', {}, 'database'),
          e.databases.some((b) => (b.windows || []).length) ? K.btn('Restaurer à une heure précise…', () => K.sqlRestore(vm, e), 'btn-sm', {}, 'history') : null) : null);
    };
    draw();
    return box;
  };

  /* ------------------------------------------------------------------ Reprise › Journaux SQL */
  K.pages.sql = {
    title: 'Journaux SQL',
    async render(el) {
      const vms = await K.get('/api/v1/sql/vms');
      el.append(K.pageHead(null, 'Les VM dont le SLA fait sauvegarder les journaux SQL Server par kastel : RPO SQL à quelques minutes, restauration d\'une base à une heure précise.',
        null, { stats: [[null, String(vms.length), 'VM'], [null, String(vms.reduce((a, v) => a + v.databases, 0)), 'bases'],
          [null, String(vms.filter((v) => v.last_run && !v.last_ok).length), 'en échec'], [null, String(vms.reduce((a, v) => a + v.blocked, 0)), 'autre outil']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'sql'));
      K.master(el, {
        search: true,
        filters: [{ key: 'ko', label: 'En échec', icon: 'circle-x', test: (v) => !!v.last_run && !v.last_ok },
          { key: 'autre', label: 'Autre outil', icon: 'triangle-alert', test: (v) => v.blocked > 0 }],
        groups: [{ key: 'vm', title: 'VM avec journaux SQL', icon: 'database', items: vms, id: (v) => v.uuid, cols: 3,
          empty: K.empty('database', 'Aucune VM avec journaux SQL', 'Activer « Journaux SQL sauvegardés par kastel » dans un SLA, ou attribuer le niveau Gold ou Platinum aux VM SQL Server.', [h('a', { class: 'btn', href: '#/niveaux' }, 'Niveaux de service')], true),
          row: (v) => ({ icon: 'database', tone: 'protect', name: v.name, sub: K.t('SLA {s}', { s: v.sla }) + ' · ' + K.t('journaux toutes les {m} min', { m: v.minutes }),
            cols: [['Bases', String(v.databases)], ['RPO SQL', K.rpoSql(v.rpo_s, v.minutes)],
              ['Dernier passage', v.last_run ? K.ago(v.last_run) : K.t('jamais')]],
            end: [v.blocked ? K.pill(K.t('{n} autre outil', { n: v.blocked }), 'warn', 'triangle-alert') : null, v.last_run ? (v.last_ok ? K.pill('réussi', 'ok') : K.pill('échec', 'danger')) : K.pill('en attente', 'pending')] }) }],
        detail(v) {
          return { icon: 'database', tone: 'protect', title: v.name, sub: K.t('SLA {s}', { s: v.sla }), status: [v.last_run ? (v.last_ok ? K.pill('réussi', 'ok') : K.pill('échec', 'danger')) : K.pill('en attente', 'pending')],
            body: K.sqlVmBlock(v), actions: [h('a', { class: 'btn', href: '#/vms?sel=' + enc('vm:' + v.uuid) }, K.icon('monitor'), K.t('Panneau de la VM'))] };
        },
      });
      K.autoRefresh(60000);
    }
  };
})();
