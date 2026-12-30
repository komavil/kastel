/* kastel — suivi : sessions (sauvegardes, restaurations, tests, fichiers, nettoyage ; journal en direct) et alertes en
   cours. Envoi des alertes par e-mail, journaux et audit : pages communes de ksocle. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  K.pages.sessions = {
    title: 'Sessions',
    async render(el, q) {
      const kind = q.get('kind') || '', state = q.get('state') || '';
      const p = new URLSearchParams({ limit: '300' });
      if (kind) p.set('kind', kind);
      if (state) p.set('state', state);
      const rows = await K.get('/api/v1/sessions?' + p.toString());
      const kSel = K.select([['', K.t('Tous les types')]].concat(Object.entries(K.KIND_LABEL).map(([k, l]) => [k, K.t(l)])), kind);
      const sSel = K.select([['', K.t('Tous les états')], ...['en attente', 'en cours', 'réussie', 'échec', 'annulée'].map((s) => [s, K.t(s)])], state);
      const apply = () => K.go('sessions?' + new URLSearchParams(Object.entries({ kind: kSel.value, state: sSel.value }).filter(([, v]) => v)).toString());
      kSel.addEventListener('change', apply); sSel.addEventListener('change', apply);
      const running = rows.filter((r) => r.state === 'en cours' || r.state === 'en attente').length;
      el.append(K.pageHead(null, 'Chaque opération de l\'appliance est une session : état, progression et journal, gardés après la fin.', null,
        { stats: [[null, String(rows.length), 'sessions affichées'], [null, String(running), 'en cours ou en attente'], [null, String(rows.filter((r) => r.state === 'échec').length), 'en échec']] }));
      el.append(h('div', { class: 'toolbar' }, K.field('Type', kSel), K.field('État', sSel)));
      el.append(K.card('Sessions', K.table([
        { label: 'Type', render: (s) => h('span', { class: 'kind-cell' }, K.icon(K.KIND_ICON[s.kind] || 'activity'), K.t(K.KIND_LABEL[s.kind] || s.kind)) },
        { label: 'Cible', key: 'target_name' },
        { label: 'Créée', render: (s) => K.date(s.created) },
        { label: 'Durée', render: (s) => s.started ? K.span((s.ended || Date.now() / 1000) - s.started) : '—' },
        { label: 'Progression', render: (s) => s.state === 'en cours' ? h('span', {}, K.bar((s.progress || 0) * 100, 'ok'), Math.round((s.progress || 0) * 100) + ' %') : '—' },
        { label: 'État', render: (s) => K.sessState(s.state) },
        { label: 'Par', key: 'actor' },
        { label: 'Erreur', render: (s) => s.error ? h('span', { class: 'txt-danger clamp3', title: K.t(s.error) }, K.t(s.error)) : null },
        { label: '', render: (s) => K.btn('Journal', () => K.watchSession(s.id, K.t(K.KIND_LABEL[s.kind] || s.kind) + ' · ' + s.target_name), 'btn-sm btn-ghost', {}, 'file-text') },
      ], rows, { empty: 'Aucune session.' }), null, 'activity'));
      const sel = (q.get('sel') || '').replace(/^s:/, '');
      if (sel) { const s = rows.find((r) => r.id === sel); K.watchSession(sel, s ? K.t(K.KIND_LABEL[s.kind] || s.kind) + ' · ' + s.target_name : 'Session'); }
      if (running) K.autoRefresh(5000);
    }
  };

  K.pages.problemes = {
    title: 'Alertes en cours',
    async render(el, q) {
      const all = q.get('all') === '1';
      const { alerts: rows, min_level: niveau } = await K.get('/api/v1/alerts/list' + (all ? '?all=true' : ''));
      el.append(K.pageHead(null, 'Échecs de sauvegarde ou de test, RPO dépassé, dépôt ou vCenter injoignable. Une alerte acquittée réapparaît si le problème revient.',
        [h('a', { class: 'btn', href: all ? '#/problemes' : '#/problemes?all=1' }, K.icon('list'), all ? 'Problèmes en cours' : 'Historique complet')]));
      el.append(K.card(all ? 'Toutes les alertes' : 'Problèmes en cours', K.table([
        { label: 'Niveau', render: (a) => K.levelPill(a.level) },
        { label: 'Date', render: (a) => K.date(a.ts) },
        { label: 'Catégorie', render: (a) => K.ALERT_KIND[a.kind] || a.kind },
        { label: 'Objet', key: 'target' },
        { label: 'Message', key: 'message' },
        { label: '', render: (a) => a.acked ? K.pill('acquittée', 'off') : K.can('operator') ? K.btn('Acquitter', async () => {
          await K.post('/api/v1/alerts/' + a.id + '/ack'); K.loadAlerts(); K.refresh();
        }, 'btn-sm btn-ghost', {}, 'check') : null },
      ], rows, { empty: 'Aucune alerte.' }), null, 'bell'));
      if (K.can('admin')) el.append(envoi(niveau));
    }
  };

  /* Niveau à partir duquel une alerte part par e-mail ; serveur d'envoi et destinataires : page Alertes de l'administration. */
  function envoi(niveau) {
    const lvl = K.select([['warning', K.t('avertissements et erreurs')], ['error', K.t('erreurs seulement')], ['info', K.t('toutes')]], niveau || 'warning');
    lvl.addEventListener('change', async () => {
      try { await K.put('/api/v1/alerts/level', { min_level: lvl.value }); K.toast('Réglage enregistré.', 'ok'); } catch (e) { K.err(e); }
    });
    return K.card('Envoi par e-mail', h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('Niveau minimal', lvl, 'Les alertes de ce niveau et au-dessus partent aux destinataires.')),
      h('div', { class: 'btn-row' }, h('a', { class: 'btn', href: '#/alerts' }, K.icon('mail'), 'Serveur d\'envoi et destinataires'))), null, 'mail');
  }
})();
