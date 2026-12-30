/* kastel — SLA déclaratifs (fréquence, rétention, dépôt, test de restaurabilité) et leurs affectations à un dossier
   ou centre de données, une étiquette vCenter ou une VM. Les nouvelles VM d'un dossier ou d'une étiquette héritent du
   SLA sans action ; l'étiquette « kastel-sla » reflète le SLA effectif dans vCenter. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const KIND = { folder: ['Dossier ou centre de données', 'folder'], tag: ['Étiquette vCenter', 'tag'], vm: ['VM', 'monitor'] };

  async function editSla(s) {
    const repos = await K.get('/api/v1/repositories');
    if (!repos.length) { K.toast('Ajouter d\'abord un dépôt.', 'warn'); K.go('repositories'); return; }
    const v = Object.assign({ name: '', frequency_hours: 24, retention_points: 14, retention_days: 0, repository_id: repos[0].id, window_start: '',
      verify_every_days: 1, test_network: '', quiesce: 1, index_files: 1, enabled: 1, app_consistency: 'preferred', vss_type: 'copy' }, s || {});
    const name = K.input({ value: v.name, maxlength: 63 });
    const freq = K.input({ type: 'number', min: 1, max: 744, value: v.frequency_hours });
    const win = K.input({ type: 'time', value: v.window_start || '' });
    const rp = K.input({ type: 'number', min: 1, max: 10000, value: v.retention_points });
    const rd = K.input({ type: 'number', min: 0, max: 3650, value: v.retention_days });
    const repo = K.select(repos.map((r) => [r.id, r.name + ' · ' + r.server + ':' + r.export]), v.repository_id);
    const ver = K.input({ type: 'number', min: 0, max: 365, value: v.verify_every_days });
    const net = K.input({ value: v.test_network || '', maxlength: 80 });
    const MODES = [['preferred', 'Préférée (repli signalé par une alerte)'], ['required', 'Exigée (échec de la session sinon)'], ['disabled', 'Désactivée (cohérence brute)']];
    const mode = K.select(MODES, v.app_consistency || (v.quiesce ? 'preferred' : 'disabled'));
    const vss = K.select([['copy', 'Copie (VSS_BT_COPY) : historique des applications inchangé'], ['full', 'Complète (VSS_BT_FULL) : la sauvegarde est enregistrée par les applications']], v.vss_type || 'copy');
    const trunc = K.check('Tronquer les journaux SQL Server après une sauvegarde réussie', !!v.truncate_sql, {}, 'Sauvegarde VSS complète requise. Les bases en mode de récupération complet sont vidées par BACKUP LOG … TO DISK = NUL : la chaîne des sauvegardes de journaux repart du point kastel.');
    const qto = K.input({ type: 'number', min: 5, max: 240, value: v.quiesce_timeout_min || 15 });
    const wu = K.input({ value: v.guest_user_windows || '', maxlength: 104, autocomplete: 'off', placeholder: '.\\svc-kastel' });
    const wp = K.input({ type: 'password', maxlength: 500, autocomplete: 'new-password', placeholder: v.guest_password_windows_set ? '••••••••' : '' });
    const lu = K.input({ value: v.guest_user_linux || '', maxlength: 104, autocomplete: 'off', placeholder: 'kastel' });
    const lp = K.input({ type: 'password', maxlength: 500, autocomplete: 'new-password', placeholder: v.guest_password_linux_set ? '••••••••' : '' });
    const ta = (val, label) => h('textarea', { class: 'input mono-sm', rows: 4, spellcheck: 'false', 'aria-label': label }, val || '');
    const preW = ta(v.pre_script_windows, 'Script pré (Windows, PowerShell)'), postW = ta(v.post_script_windows, 'Script post (Windows, PowerShell)');
    const preL = ta(v.pre_script_linux, 'Script pré (Linux, sh)'), postL = ta(v.post_script_linux, 'Script post (Linux, sh)');
    const sto = K.input({ type: 'number', min: 10, max: 3600, value: v.script_timeout_s || 300 });
    const sfail = K.select([['fail', 'Échec de la session'], ['alert', 'Alerte, la sauvegarde continue']], v.script_failure || 'fail');
    /* Avertissement de la troncature SQL : sous la case et dans la confirmation au cochage. */
    const truncWarn = () => K.note(h('div', {}, h('strong', {}, K.t("À n'activer que si kastel est le seul à sauvegarder SQL Server sur cette VM : la troncature casse la chaîne des sauvegardes de journaux de tout autre outil (plan de maintenance, Veeam…) et la restauration à une heure précise n'est possible qu'aux points kastel.")), h('div', { class: 'muted' }, K.t('Par défaut : désactivée (VSS copie, pas de troncature).')),
      h('div', { class: 'muted' }, K.t('Avec « Journaux SQL sauvegardés par kastel », la troncature est inutile : chaque sauvegarde de journal par kastel vide déjà la partie inactive du journal.'))), 'warn');
    const truncNote = truncWarn();
    /* journaux SQL Server sauvegardés par kastel (0.6.4) : exclusifs de la troncature (BACKUP LOG … TO DISK = NUL casse la chaîne) */
    const logs = K.check('Journaux SQL sauvegardés par kastel (restauration d\'une base à une heure précise)', !!v.sql_logs, {}, 'Compte invité Windows avec l\'usage « Journaux SQL Server » : administrateur de la VM et membre sysadmin de l\'instance.');
    const lmin = K.input({ type: 'number', min: 5, max: 60, value: v.sql_log_minutes || 15 });
    const lret = K.input({ type: 'number', min: 1, max: 365, value: v.sql_log_retention_days || 14 });
    const lbase = K.input({ type: 'number', min: 1, max: 31, value: v.sql_base_every_days || 7 });
    const logsBox = h('div', { class: 'form-grid' }, K.field('Journal toutes les (minutes)', lmin, '5 à 60 : c\'est le RPO SQL visé.'),
      K.field('Conservation (jours)', lret, '1 à 365.'), K.field('Base complète native tous les (jours)', lbase, '1 à 31.'));
    const exclu = h('div');
    const syncTrunc = () => {
      const ok = vss.value === 'full' && mode.value !== 'disabled' && !logs.input.checked;
      trunc.input.disabled = !ok; if (!ok) trunc.input.checked = false;
      logs.input.disabled = trunc.input.checked;
      logsBox.hidden = !logs.input.checked;
      K.add(K.clear(exclu), logs.input.checked ? K.note('Troncature désactivée : kastel sauvegarde lui-même les journaux de ces bases (l\'une ou l\'autre).', 'info') : null);
    };
    trunc.input.addEventListener('change', () => {
      if (!trunc.input.checked) { syncTrunc(); return; }
      trunc.input.checked = false;
      K.modal('Tronquer les journaux SQL Server', truncWarn(), [{ label: 'Annuler', kind: 'btn-ghost' },
        { label: 'Activer la troncature', kind: 'btn-danger-fill', icon: 'triangle-alert', action: () => { trunc.input.checked = true; syncTrunc(); } }],
        { icon: 'triangle-alert', tone: 'danger' });
    });
    vss.addEventListener('change', syncTrunc); mode.addEventListener('change', syncTrunc); logs.input.addEventListener('change', syncTrunc); syncTrunc();
    /* compte partagé du SLA (0.6.4) : envoyé aux VM sans identifiant invité propre ; jamais d'office (décoché à la création) */
    const shared = K.check('Partager le compte du SLA avec les VM sans identifiant propre', !!(s && v.guest_shared));
    const sharedWarn = h('div');
    const syncShared = () => K.add(K.clear(sharedWarn), shared.input.checked ? K.note(h('strong', {}, K.t('Compte partagé par toutes les VM du SLA : un invité compromis peut le lire et le rejouer sur les autres VM. Préférez un identifiant par VM (Infrastructure › Comptes invités).')), 'warn') : null);
    shared.input.addEventListener('change', syncShared); syncShared();
    const ix = K.check('Indexer les fichiers de chaque point (recherche globale)', !!v.index_files);
    const en = K.check('SLA actif (planification des sauvegardes et des tests)', !!v.enabled);
    // formulaire dense : un onglet par fonction (charte 3.5)
    const panes = K.panes([
      ['gen', 'Planification', [
        K.field('Nom', name, 'Aussi le nom de l\'étiquette vCenter de la catégorie kastel-sla.'),
        h('div', { class: 'label-upper' }, 'Fréquence'),
        h('div', { class: 'form-grid' }, K.field('Toutes les (heures)', freq), K.field('Heure de départ (facultatif)', win, 'Vide : dès que la période est écoulée.')),
        h('div', { class: 'label-upper' }, 'Rétention'),
        h('div', { class: 'form-grid' }, K.field('Derniers points gardés', rp), K.field('ou points de moins de (jours)', rd, '0 : seulement le nombre de points. Le dernier point vérifié est toujours gardé.')),
        h('div', { class: 'label-upper' }, 'Cible'),
        K.field('Dépôt', repo),
        h('div', { class: 'label-upper' }, 'Test de restaurabilité (RPO prouvé)'),
        h('div', { class: 'form-grid' }, K.field('Tester tous les (jours)', ver, '0 : pas de test automatique.'),
          K.field('Groupe de ports isolé', net, 'Sans uplink (refusé sinon). Vide : celui de la seconde carte de l\'appliance.')),
        ix.el, en.el], 'calendar-clock'],
      ['coh', 'Cohérence et SQL', [
        h('div', { class: 'label-upper' }, 'Cohérence applicative (traitement invité)'),
        h('div', { class: 'form-grid' }, K.field('Cohérence applicative', mode, 'Le niveau réellement obtenu (applicative, système de fichiers, brute) est relu après chaque snapshot et enregistré dans le point.'),
          K.field('Délai de quiescence (minutes)', qto, '5 à 240 minutes (VMware Tools).')),
        K.field('Type de sauvegarde VSS (Windows)', vss),
        h('div', { class: 'label-upper' }, 'Journaux SQL Server'),
        logs.el, logsBox, exclu, trunc.el, truncNote], 'database'],
      ['cpt', 'Comptes invités', [
        K.note('Utilisés par VMware Tools, sans accès réseau à la VM : scripts, état des writers VSS, journaux SQL, changement d\'adresse. Une VM liée à un identifiant propre (Infrastructure › Comptes invités) n\'utilise jamais ces comptes. Les mots de passe sont chiffrés et jamais réaffichés ; vide : inchangé.', 'info'),
        h('div', { class: 'form-grid' }, K.field('Compte Windows', wu), K.field('Mot de passe Windows', wp)),
        h('div', { class: 'form-grid' }, K.field('Compte Linux', lu), K.field('Mot de passe Linux', lp)),
        shared.el, sharedWarn,
        h('div', { class: 'btn-row' }, h('a', { class: 'btn btn-sm', href: '#/comptes-invites' }, K.icon('key-round'), K.t('Comptes invités par VM')))], 'key-round'],
      ['scr', 'Scripts', [
        K.note('Script pré : avant le snapshot (mise en pause de l\'application) ; script post : juste après, même si le snapshot échoue. Code retour 0 = réussi.', 'info'),
        h('div', { class: 'form-grid' }, K.field('Script pré (Windows, PowerShell)', preW), K.field('Script post (Windows, PowerShell)', postW)),
        h('div', { class: 'form-grid' }, K.field('Script pré (Linux, sh)', preL), K.field('Script post (Linux, sh)', postL)),
        h('div', { class: 'form-grid' }, K.field('Délai d\'un script (secondes)', sto), K.field('Si un script échoue', sfail))], 'terminal']]);
    K.modal(s ? K.t('Modifier le SLA {n}', { n: s.name }) : 'Nouveau SLA', panes, [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: s ? 'Enregistrer' : 'Créer', kind: 'btn-primary', icon: 'save', action: async () => {
        const body = { name: name.value.trim(), frequency_hours: +freq.value, retention_points: +rp.value, retention_days: +rd.value, repository_id: repo.value,
          window_start: win.value || null, verify_every_days: +ver.value, test_network: net.value.trim() || null, index_files: ix.input.checked, enabled: en.input.checked,
          app_consistency: mode.value, vss_type: vss.value, truncate_sql: trunc.input.checked, quiesce_timeout_min: +qto.value,
          guest_user_windows: wu.value.trim(), guest_user_linux: lu.value.trim(), pre_script_windows: preW.value, post_script_windows: postW.value,
          pre_script_linux: preL.value, post_script_linux: postL.value, script_timeout_s: +sto.value, script_failure: sfail.value,
          guest_shared: shared.input.checked, sql_logs: logs.input.checked };
        if (logs.input.checked) Object.assign(body, { sql_log_minutes: +lmin.value, sql_log_retention_days: +lret.value, sql_base_every_days: +lbase.value });
        if (wp.value) body.guest_password_windows = wp.value;
        if (lp.value) body.guest_password_linux = lp.value;
        if (s) await K.put('/api/v1/slas/' + enc(s.id), body); else await K.post('/api/v1/slas', body);
        K.toast(s ? 'SLA enregistré.' : 'SLA créé.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'calendar-clock', tone: 'protect' });
  }

  async function assign(slas, preset) {
    const vcs = await K.get('/api/v1/vcenters');
    if (!vcs.length) { K.toast('Ajouter d\'abord un vCenter.', 'warn'); K.go('vcenters'); return; }
    const vc = K.select(vcs.map((v) => [v.id, v.host]), vcs[0].id);
    const sla = K.select(slas.map((s) => [s.id, s.name]), preset || (slas[0] || {}).id);
    let kind = 'folder';
    const kinds = K.choices(Object.entries(KIND).map(([k, [t, i]]) => ({ value: k, icon: i, title: K.t(t), tone: 'protect' })), kind, (x) => { kind = x; load(); });
    const filt = K.input({ type: 'search', 'aria-label': 'Filtrer la liste' });
    const pick = h('div', { class: 'pick' });
    let items = [];
    const draw = () => {
      const f = filt.value.trim().toLowerCase();
      K.add(K.clear(pick), items.filter((x) => !f || x.label.toLowerCase().includes(f)).slice(0, 400).map((x) => h('label', {},
        h('input', { type: 'radio', name: 'obj', value: x.ref, dataset: { label: x.label } }), K.icon(KIND[kind][1], 'ico-sm'), x.label, x.sub ? h('span', { class: 'sub' }, x.sub) : null)));
      if (!items.length) pick.append(h('p', { class: 'muted' }, 'Aucun objet.'));
    };
    const load = async () => {
      K.clear(pick).append(K.loading());
      try {
        if (kind === 'folder') items = (await K.get('/api/v1/vcenters/' + enc(vc.value) + '/folders')).map((x) => ({ ref: x.moid, label: x.path, sub: K.t(x.kind === 'datacenter' ? 'centre de données' : 'dossier') }));
        else if (kind === 'tag') items = (await K.get('/api/v1/vcenters/' + enc(vc.value) + '/tags')).filter((t) => t.category !== 'kastel-sla').map((x) => ({ ref: x.id, label: x.category + ' / ' + x.name, sub: '' }));
        else items = (await K.get('/api/v1/vms')).filter((x) => x.vcenter_id === vc.value).map((x) => ({ ref: x.moid, label: x.name, sub: x.sla_name ? 'SLA ' + x.sla_name : '' }));
      } catch (e) { items = []; K.clear(pick).append(K.note(e.detail || e.message, 'danger')); return; }
      draw();
    };
    filt.addEventListener('input', draw);
    vc.addEventListener('change', load);
    K.modal('Affecter un SLA', h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('SLA', sla), K.field('vCenter', vc)),
      kinds, h('div', { class: 'search' }, K.icon('search'), filt), pick,
      K.note('Priorité : affectation directe à la VM, puis étiquette, puis dossier le plus proche (jusqu\'au centre de données).', 'info')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Affecter', kind: 'btn-primary', icon: 'check', action: async () => {
        const r = pick.querySelector('input:checked');
        if (!r) { K.toast('Choisir un objet.', 'error'); return true; }
        const res = await K.post('/api/v1/assignments', { sla_id: sla.value, vcenter_id: vc.value, kind, ref: r.value, label: r.dataset.label });
        K.toast(K.t('SLA affecté : {p} VM protégées, {t} étiquette(s) mise(s) à jour.', { p: res.sync.protected, t: res.sync.tags_changed }), 'ok');
        K.refresh();
      } }], { wide: true, icon: 'calendar-clock', tone: 'protect' });
    load();
  }

  async function unassign(a) {
    const r = await K.post('/api/v1/assignments', { sla_id: null, vcenter_id: a.vcenter_id, kind: a.kind, ref: a.ref, label: a.label });
    K.toast(K.t('Affectation retirée ({p} VM protégées).', { p: r.sync.protected }), 'ok');
    K.refresh();
  }

  K.pages.slas = {
    title: 'SLA',
    async render(el) {
      const [slas, repos] = await Promise.all([K.get('/api/v1/slas'), K.get('/api/v1/repositories')]);
      const repoName = (id) => (repos.find((r) => r.id === id) || {}).name || id;
      el.append(K.pageHead(null, 'Une politique déclarative : la fréquence, la rétention, le dépôt et le test de restaurabilité. Affectée à un dossier, une étiquette ou une VM, elle protège aussi les VM créées ensuite.',
        [K.can('admin') ? K.btn('Nouveau SLA', () => editSla(null), 'btn-primary', {}, 'plus') : null,
          K.can('operator') && slas.length ? K.btn('Affecter un SLA…', () => assign(slas), '', {}, 'calendar-clock') : null]));
      el.append(K.tabs(K.REPRISE_TABS, 'slas'));
      K.master(el, {
        search: true,
        groups: [{ key: 's', title: 'SLA', icon: 'calendar-clock', items: slas, id: (s) => s.id, cols: 3,
          empty: K.empty('calendar-clock', 'Aucun SLA', 'Créer un SLA (un dépôt est nécessaire), puis l\'affecter.', K.can('admin') ? [K.btn('Nouveau SLA', () => editSla(null), 'btn-primary', {}, 'plus')] : null, true),
          row: (s) => ({ icon: 'calendar-clock', tone: 'protect', name: s.name, sub: K.t('toutes les {f} h', { f: s.frequency_hours }) + (s.window_start ? ' · ' + K.t('départ {w}', { w: s.window_start }) : ''),
            cols: [['Rétention', K.plural(s.retention_points, 'point') + (s.retention_days ? ' · ' + s.retention_days + (K.lang === 'fr' ? ' j' : ' d') : '')],
              ['Test', s.verify_every_days ? K.t('tous les {d} j', { d: s.verify_every_days }) : K.t('aucun')], ['VM', String(s.vms)]],
            end: [s.enabled ? K.pill('actif', 'ok') : K.pill('suspendu', 'off')] }) }],
        detail(s) {
          return { icon: 'calendar-clock', tone: 'protect', title: s.name, sub: K.t('toutes les {f} h', { f: s.frequency_hours }), status: [s.enabled ? K.pill('actif', 'ok') : K.pill('suspendu', 'off')],
            body: h('div', {}, K.summary([['Fréquence', K.t('toutes les {f} h', { f: s.frequency_hours })], ['Heure de départ', s.window_start || '—'],
              ['Rétention', K.plural(s.retention_points, 'point') + (s.retention_days ? K.t(' ou {d} jours', { d: s.retention_days }) : '')],
              ['Dépôt', repoName(s.repository_id)], ['Test de restaurabilité', s.verify_every_days ? K.t('tous les {d} j', { d: s.verify_every_days }) : 'aucun'],
              ['Réseau de test', s.test_network || K.t('seconde carte de l\'appliance')], ['Cohérence applicative', K.t({ required: 'exigée', preferred: 'préférée', disabled: 'désactivée' }[s.app_consistency] || s.app_consistency)],
              ['VSS (Windows)', K.t(s.vss_type === 'full' ? 'complète' : 'copie') + (s.truncate_sql ? ' · ' + K.t('journaux SQL tronqués') : '')],
              ['Comptes invités', [s.guest_user_windows ? 'Windows ' + s.guest_user_windows + (s.guest_password_windows_set ? '' : ' ' + K.t('(sans mot de passe)')) : null,
                s.guest_user_linux ? 'Linux ' + s.guest_user_linux + (s.guest_password_linux_set ? '' : ' ' + K.t('(sans mot de passe)')) : null].filter(Boolean).join(' · ') || K.t('aucun')],
              ['Journaux SQL', s.sql_logs ? K.t('toutes les {m} min, gardés {d} j, base complète tous les {b} j', { m: s.sql_log_minutes, d: s.sql_log_retention_days, b: s.sql_base_every_days }) : K.t('non sauvegardés par kastel')],
              ['Compte partagé', s.guest_user_windows || s.guest_user_linux ? (s.guest_shared ? K.pill('envoyé aux VM sans identifiant', 'warn', 'users') : K.pill('jamais envoyé', 'ok')) : K.t('aucun')],
              ['Scripts', [s.pre_script_windows || s.post_script_windows ? 'Windows' : null, s.pre_script_linux || s.post_script_linux ? 'Linux' : null].filter(Boolean).join(' · ') || K.t('aucun')], ['Index des fichiers', s.index_files ? 'oui' : 'non'],
              ['VM protégées', String(s.vms)]]),
            K.dsection('Affectations', 'link', s.assignments.length ? K.table([
              { label: 'Objet', render: (a) => h('span', { class: 'btn-row' }, K.icon(KIND[a.kind][1], 'ico-sm'), a.label) },
              { label: 'Type', render: (a) => K.t(KIND[a.kind][0]) },
              { label: '', render: (a) => K.can('operator') ? K.btn('Retirer', () => unassign(a), 'btn-sm btn-ghost', {}, 'unlink') : null },
            ], s.assignments, { compact: true }) : h('p', { class: 'muted' }, 'Aucune affectation.'))),
            actions: [K.can('operator') ? K.btn('Affecter…', () => assign(slas, s.id), '', {}, 'link') : null,
              K.can('admin') ? K.btn('Modifier', () => editSla(s), '', {}, 'pencil') : null,
              K.can('admin') ? K.btn('Supprimer', () => K.confirmDanger('Supprimer le SLA', K.t('Les VM couvertes par {n} ne seront plus sauvegardées ; leurs points restent dans le dépôt.', { n: s.name }), s.name, async () => {
                await K.del('/api/v1/slas/' + enc(s.id)); K.toast('SLA supprimé.', 'ok'); K.refresh();
              }), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
    }
  };
})();
