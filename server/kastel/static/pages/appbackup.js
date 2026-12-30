/* kastel — sauvegarde de l'application (.kbak, norme commune des applis) : planification et destination (SMB, NFS,
   SFTP, dépôt kastel), sauvegarde manuelle et téléchargement, restauration (aperçu, sauvegarde automatique de l'état
   courant, redémarrage). Le formulaire de destination et le parcours de restauration servent aussi à l'assistant de
   premier démarrage (pages/assistant.js). Distinct du fichier de configuration (page Configuration). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  K.AB_TYPES = [['smb', 'SMB (NAS, serveur Windows)'], ['nfs', 'NFS'], ['sftp', 'SFTP'], ['repo', 'Dépôt kastel']];

  /* Formulaire de destination. opts.repos : dépôts de l'appliance (type « Dépôt kastel ») ; opts.setup : assistant
     (le dépôt kastel se lit alors par son export NFS, dossier kastel-appbackup). */
  K.abDestForm = function (cur, opts = {}) {
    cur = cur || { type: 'smb' };
    const types = opts.setup ? [['smb', 'SMB (NAS, serveur Windows)'], ['nfs', 'NFS'], ['sftp', 'SFTP'], ['repo-nfs', 'Dépôt kastel (export NFS du dépôt)']]
      : K.AB_TYPES.filter(([t]) => t !== 'repo' || (opts.repos || []).length);
    const type = K.select(types, cur.type || 'smb');
    const f = {
      server: K.input({ value: cur.server || '', maxlength: 253 }),
      share: K.input({ value: cur.share || '', maxlength: 80 }),
      export: K.input({ value: cur.export || '', maxlength: 251 }),
      path: K.input({ value: cur.path || '', maxlength: 250 }),
      username: K.input({ value: cur.username || '', autocomplete: 'off', maxlength: 128 }),
      domain: K.input({ value: cur.domain || '', maxlength: 128 }),
      version: K.select([['3.1.1', 'SMB 3.1.1'], ['3.0', 'SMB 3.0'], ['2.1', 'SMB 2.1'], ['2.0', 'SMB 2.0']], cur.version || '3.0'),
      port: K.input({ type: 'number', min: 1, max: 65535, value: cur.port || 22 }),
      auth: K.select([['password', 'Mot de passe'], ['key', 'Clé SSH de l\'appliance']], cur.auth || 'password'),
      repository_id: K.select((opts.repos || []).map((r) => [r.id, r.name]), cur.repository_id || ''),
      password: K.input({ type: 'password', autocomplete: 'new-password' }),
    };
    const rows = {
      server: K.field('Serveur', f.server, 'Nom DNS ou adresse IP (ex. nas.exemple.lan).'),
      share: K.field('Partage', f.share, 'Nom du partage (ex. sauvegardes).'),
      export: K.field('Export NFS', f.export, 'Ex. /srv/sauvegardes ; NFS 4 (port 2049/TCP).'),
      path: K.field('Dossier', f.path, 'Sous-dossier, créé au besoin ; vide : racine.'),
      username: K.field('Compte', f.username), domain: K.field('Domaine (facultatif)', f.domain),
      version: K.field('Version SMB', f.version), port: K.field('Port', f.port), auth: K.field('Authentification', f.auth),
      repository_id: K.field('Dépôt', f.repository_id, 'Fichiers dans le dossier kastel-appbackup à la racine du dépôt : lisibles par une appliance neuve depuis l\'export NFS du dépôt.'),
      password: K.field('Mot de passe', f.password, opts.passwordSet ? 'Vide : mot de passe enregistré gardé (jamais réaffiché).' : 'Chiffré sur l\'appliance, jamais réaffiché.'),
    };
    const vis = { smb: ['server', 'share', 'path', 'username', 'domain', 'version', 'password'], nfs: ['server', 'export', 'path'],
      sftp: ['server', 'port', 'username', 'auth', 'path', 'password'], repo: ['repository_id'], 'repo-nfs': ['server', 'export'] };
    const keyBox = h('div');
    const grid = h('div', { class: 'form-grid' }, Object.values(rows));
    const maj = () => {
      const t = type.value;
      for (const [k, r] of Object.entries(rows)) r.style.display = vis[t].includes(k) && !(k === 'password' && t === 'sftp' && f.auth.value === 'key') ? '' : 'none';
      K.clear(keyBox);
      if (t === 'sftp' && f.auth.value === 'key' && opts.keyBox) keyBox.append(opts.keyBox());
    };
    type.addEventListener('change', maj); f.auth.addEventListener('change', maj);
    maj();
    return {
      el: h('div', { class: 'form' }, K.field('Type de destination', type), grid, keyBox),
      value() {
        const t = type.value;
        if (t === 'repo') return { type: 'repo', repository_id: f.repository_id.value };
        if (t === 'repo-nfs') return { type: 'nfs', server: f.server.value.trim(), export: f.export.value.trim(), path: 'kastel-appbackup' };
        const d = { type: t, server: f.server.value.trim(), path: f.path.value.trim() };
        if (t === 'smb') Object.assign(d, { share: f.share.value.trim(), username: f.username.value.trim(), domain: f.domain.value.trim(), version: f.version.value });
        if (t === 'nfs') d.export = f.export.value.trim();
        if (t === 'sftp') Object.assign(d, { username: f.username.value.trim(), port: +f.port.value || 22, auth: f.auth.value });
        return d;
      },
      password: () => f.password.value,
    };
  };

  /* Envoi d'un fichier (corps brut) ; headers : session de l'assistant. */
  K.abUpload = async function (url, file, headers) {
    const res = await fetch(url + '?filename=' + enc(file.name), { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/octet-stream', ...K.ENTETES, ...headers }, body: file });
    let d = null; try { d = await res.json(); } catch (_) { d = null; }
    if (!res.ok) throw new K.ApiError(res.status, (d && d.detail) || 'HTTP ' + res.status);
    return d;
  };

  K.abHeader = (e, nom) => K.summary([['Fichier', nom || '—'], ['Appli', e.app + ' ' + e.version], ['Appliance d\'origine', e.host],
    ['Créée le', e.created], ['Empreinte (SHA-256)', h('code', { class: 'mono-sm wrap' }, e.sha256)]]);

  K.abSummary = function (p) {
    const s = p.summary || {};
    return h('div', { class: 'form' },
      K.note(K.t('Fichier déchiffré et contrôlé : {n} éléments, empreintes conformes.', { n: p.items }), 'ok'),
      K.summary([
        ['Comptes locaux', String(s.local_users) + (s.admins && s.admins.length ? ' (' + s.admins.join(', ') + ')' : '')],
        ['Jetons d\'API', String(s.tokens)], ['Accès centralisé', [s.oidc ? 'OIDC' : null, s.ad ? 'Active Directory' : null].filter(Boolean).join(', ') || K.t('aucun')],
        ['vCenter', (s.vcenter_hosts || []).join(', ') || '—'], ['Dépôts', (s.repository_names || []).join(', ') || '—'],
        ['SLA / affectations', s.slas + ' / ' + s.assignments], ['VM inventoriées', String(s.vms)], ['Partages', String(s.shares)],
        ['Nœuds kstore', s.kstore_nodes === undefined || s.kstore_nodes === null ? '—' : String(s.kstore_nodes)],
        ['Plans de reprise', s.recovery_plans === undefined || s.recovery_plans === null ? '—' : String(s.recovery_plans)],
        ['Points de restauration', String(s.points)], ['Fichiers indexés', K.num(s.file_entries)],
        ['Sessions / alertes / audit', s.sessions + ' / ' + s.alerts + ' / ' + s.audit], ['Secrets', String(s.secrets)],
        ['Clés brutes de dépôts', String(s.repo_keys)], ['Fichiers système', (s.etc || []).join(', ') || '—'],
        ['Nom d\'hôte de la sauvegarde', (s.system && s.system.hostname) || '—'], ['Nom d\'hôte actuel', p.current.hostname],
      ]));
  };

  /* Parcours de restauration commun : source (fichier ou destination) → phrase de passe → aperçu → options →
     restauration. api : { upload(file), list(), fetch(name), preview(token, phrase), apply(token, phrase, identity) }. */
  K.abRestoreFlow = function (api, opts = {}) {
    const out = h('div', { class: 'form' });
    let token = null;
    const step = h('div', { class: 'form' });
    const file = h('input', { type: 'file', class: 'input', accept: '.kbak', 'aria-label': 'Fichier .kbak' });
    const destList = h('div');
    const choisi = async (r) => {
      token = r.token;
      K.clear(step).append(K.abHeader(r.header, r.name), phraseForm());
    };
    const src = h('div', { class: 'form' },
      K.field('Fichier .kbak (téléversé depuis ce poste)', file),
      h('div', { class: 'btn-row' }, K.btn('Envoyer le fichier', async () => {
        const f = file.files && file.files[0];
        if (!f) { K.toast('Choisir le fichier .kbak.', 'error'); return; }
        K.clear(step).append(K.loading('Envoi du fichier…'));
        try { await choisi(await api.upload(f)); } catch (e) { K.clear(step); throw e; }
      }, 'btn-primary', {}, 'upload'),
      api.list ? K.btn('Lister la destination', async () => {
        K.clear(destList).append(K.loading('Lecture de la destination…'));
        let r;
        try { r = await api.list(); } catch (e) { K.clear(destList); throw e; }
        K.clear(destList).append(h('p', { class: 'muted' }, r.destination), K.table([
          { label: 'Fichier', render: (x) => h('span', { class: 'mono-sm' }, x.name) },
          { label: 'Taille', render: (x) => K.bytes(x.size) },
          { label: '', render: (x) => K.btn('Choisir', async () => { K.clear(step).append(K.loading('Copie depuis la destination…')); await choisi(await api.fetch(x.name)); }, 'btn-sm', {}, 'download') },
        ], r.files, { compact: true, empty: 'Aucun fichier .kbak à cet endroit.' }));
      }, '', {}, 'list') : null), destList);
    function phraseForm() {
      const ph = K.input({ type: 'password', autocomplete: 'off' });
      const res = h('div');
      return h('div', { class: 'form' },
        K.field('Phrase de passe de la sauvegarde', ph),
        h('div', { class: 'btn-row' }, K.btn('Déchiffrer et contrôler', async () => {
          K.clear(res).append(K.loading('Déchiffrement et contrôle des empreintes…'));
          let p;
          try { p = await api.preview(token, ph.value); } catch (e) { K.clear(res).append(K.note(e.detail || e.message, 'danger')); return; }
          const ident = K.check('Reprendre le nom d\'hôte, le réseau et le certificat de l\'ancienne appliance', false, {},
            'Seulement si l\'ancienne appliance est arrêtée pour de bon (même adresse IP) : l\'appliance redémarre ensuite. Sinon le réseau et le nom actuels sont gardés et seul le service redémarre.');
          K.clear(res).append(K.abSummary(p),
            K.note('Tout l\'état actuel de cette appliance est remplacé (comptes, jetons, vCenter, dépôts, SLA, catalogue, historique). Une sauvegarde automatique de l\'état actuel est faite avant. Les données des dépôts ne sont pas touchées.', 'warn'),
            ident.el,
            h('div', { class: 'btn-row' }, K.btn('Restaurer', async () => {
              const r = await api.apply(token, ph.value, ident.input.checked);
              if (!r) return;
              K.clear(out).append(K.note(r.restart === 'reboot'
                ? K.t('Restauration faite (sauvegarde de {h} du {d}). L\'appliance redémarre avec l\'identité de l\'ancienne : rouvrir l\'interface à son adresse.', { h: r.restored.host, d: r.restored.created })
                : K.t('Restauration faite (sauvegarde de {h} du {d}). Le service redémarre : se reconnecter avec un compte de la sauvegarde.', { h: r.restored.host, d: r.restored.created }), 'ok'),
              K.summary([['Sauvegarde automatique de l\'état d\'avant', r.pre_backup.file]]));
              if (opts.onDone) opts.onDone(r);
            }, 'btn-danger-fill', {}, 'rotate-ccw')));
        }, 'btn-primary', {}, 'shield-check')), res);
    }
    out.append(src, step);
    return out;
  };

  /* Retour à la page de connexion une fois le service redémarré (aucune attente active : un essai à chaque clic). */
  K.abAfterRestart = (box) => box.append(h('div', { class: 'btn-row' }, h('a', { class: 'btn btn-primary', href: '/' }, K.icon('log-in'), 'Aller à la connexion')));

  K.pages.appbackup = {
    title: 'Sauvegarde de l\'application',
    async render(el) {
      const [s, repos] = await Promise.all([K.get('/api/v1/appbackup'), K.get('/api/v1/repositories').catch(() => [])]);
      el.append(K.pageHead(null, 'Un fichier .kbak chiffré contient tout l\'état de l\'appliance : base complète (comptes, jetons, OIDC/AD, vCenter, dépôts et leurs clés, SLA et affectations, catalogue des points et index des fichiers, sessions, alertes, journal d\'audit), secrets, certificats. Il remet une appliance neuve exactement dans cet état ; les données des dépôts n\'y sont pas (elles restent dans les dépôts). Ce n\'est pas le fichier de configuration (page Configuration), qui décrit seulement les réglages choisis.',
        [h('a', { class: 'btn', href: '#/config' }, K.icon('archive'), 'Fichier de configuration')]));
      const st = s.state || {};
      // ---------------------------------------------------------- état
      const run = (dest) => async () => {
        const r = await K.post('/api/v1/appbackup/run', { destination: dest });
        const fin = await K.watchSession(r.session, K.t('Sauvegarde de l\'application'), { icon: 'hard-drive-download', onDone: (x, extra) => {
          let res = {}; try { res = typeof x.result === 'string' ? JSON.parse(x.result) : (x.result || {}); } catch (_) { res = {}; }
          if (x.state === 'réussie' && res.download) extra.append(h('div', { class: 'btn-row' }, K.btn('Télécharger ' + res.download, () => download(res.download), 'btn-primary', {}, 'download')));
        } });
        if (fin) K.refresh();
      };
      el.append(K.card('État', h('div', { class: 'form' },
        st.last_error && (!st.last_ok || (st.last_error_at || 0) > st.last_ok) ? K.note(K.t('Dernier échec ({d}) : {e}', { d: K.date(st.last_error_at), e: K.t(st.last_error) }), 'danger') : null,
        st.restored ? K.note(K.t('Appliance restaurée le {d} depuis la sauvegarde de {h} du {c} ; état d\'avant gardé dans {f}.', { d: K.date(st.restored.ts), h: st.restored.from_host, c: st.restored.created, f: st.restored.pre_backup }), 'info') : null,
        K.summary([
          ['Sauvegarde planifiée', s.enabled ? K.pill(K.t('quotidienne à {t}', { t: s.time }), 'ok', 'calendar-clock') : K.pill('désactivée', 'off')],
          ['Destination', s.destination ? document.createTextNode(destLabel(s.destination, repos)) : '—'],
          ['Rétention', K.t('{n} fichiers', { n: s.retention })],
          ['Dernière réussite', st.last_ok ? h('span', {}, K.date(st.last_ok), ' · ', h('span', { class: 'mono-sm' }, st.last_file || ''), ' · ', K.bytes(st.last_size || 0)) : K.pill('jamais', 'off')],
          ['Prochaine', s.next ? K.date(s.next) : '—'],
          ['Phrase de passe', s.passphrase_set ? K.pill('définie', 'ok') : K.pill('à définir', 'warn')],
        ]),
        h('div', { class: 'btn-row' },
          K.btn('Sauvegarder vers la destination', run(true), 'btn-primary', s.destination && s.passphrase_set ? {} : { disabled: true }, 'hard-drive-download'),
          K.btn('Sauvegarder et télécharger', run(false), '', s.passphrase_set ? {} : { disabled: true }, 'download'))), null, 'hard-drive-download'));

      // ---------------------------------------------------------- planification et destination
      const enabled = K.check('Sauvegarde planifiée (quotidienne)', s.enabled);
      const time = K.input({ type: 'time', value: s.time || '02:00' });
      const ret = K.input({ type: 'number', min: 1, max: 365, value: s.retention || 14 });
      const pass = K.input({ type: 'password', autocomplete: 'new-password' });
      const pass2 = K.input({ type: 'password', autocomplete: 'new-password' });
      let pub = s.ssh_public_key;
      const keyBox = () => {
        const box = h('div', { class: 'form' });
        const draw = () => K.clear(box).append(pub ? K.field('Clé publique de l\'appliance (à ajouter à authorized_keys du compte SFTP)', h('code', { class: 'mono-sm wrap' }, pub)) : K.note('Aucune clé : la générer, puis l\'ajouter au compte SFTP.', 'info'),
          h('div', { class: 'btn-row' }, K.btn(pub ? 'Générer une nouvelle clé' : 'Générer la clé', async () => { pub = (await K.post('/api/v1/appbackup/ssh-key', {})).public_key; draw(); }, '', {}, 'key-round')));
        draw();
        return box;
      };
      const dest = K.abDestForm(s.destination, { repos, passwordSet: s.destination_password_set, keyBox });
      const body = () => {
        if (pass.value && pass.value !== pass2.value) throw new Error(K.t('Les phrases de passe diffèrent.'));
        const pw = dest.password();
        return { enabled: enabled.input.checked, time: time.value, retention: +ret.value, destination: dest.value(),
          destination_password: pw || null, passphrase: pass.value || null };
      };
      K.add(el, K.card('Planification et destination', h('form', { class: 'form', onsubmit: async (e) => {
        e.preventDefault();
        try {
          const b = body();
          const av = s.destination || {};
          const ailleurs = Object.entries(b.destination || {}).some(([k, v]) => String(v || '') !== String(av[k] || ''));
          const moins = (s.enabled && !b.enabled) || b.retention < s.retention;
          if (ailleurs || moins || b.passphrase || b.destination_password) {        // le fichier contient tous les accès : preuve d'identité
            b.totp = await K.askTotp('Sauvegarde de l\'application', 'Le fichier de sauvegarde contient tous les accès de l\'appliance : confirmer le changement de destination ou de phrase de passe, l\'arrêt de la sauvegarde ou la baisse du nombre de fichiers gardés.');
            if (b.totp === null) return;
          }
          await K.put('/api/v1/appbackup/settings', b); K.toast('Réglages enregistrés.', 'ok'); K.refresh(); } catch (er) { K.err(er); }
      } },
      enabled.el,
      h('div', { class: 'form-grid' }, K.field('Heure', time, 'Heure locale de l\'appliance (défaut 02:00).'), K.field('Fichiers gardés', ret, 'Les plus anciens fichiers de cette appliance sont supprimés de la destination (défaut 14).')),
      dest.el,
      h('div', { class: 'form-grid' }, K.field('Phrase de passe du fichier', pass, s.passphrase_set ? 'Vide : phrase enregistrée gardée. Sans elle, le fichier est illisible : la garder hors de l\'appliance.' : '12 caractères minimum. Sans elle, le fichier est illisible : la garder hors de l\'appliance.'),
        K.field('Confirmation', pass2)),
      K.note('Ports sortants vers la destination : SMB 445/TCP, NFS 2049/TCP, SFTP 22/TCP (ou le port réglé) ; dépôt kastel : montage du dépôt (2049/TCP). Voir la page Ports.', 'info'),
      h('div', { class: 'btn-row' },
        K.btn('Tester la destination', async () => {
          const pw = dest.password();
          const r = await K.post('/api/v1/appbackup/test', { destination: dest.value(), destination_password: pw || null });
          K.toast(K.t('Destination joignable en {ms} ms ({n} fichier(s) .kbak déjà présents).', { ms: r.ms, n: r.files }) + (r.host_key ? ' ' + K.t('Clé de l\'hôte SFTP : {k}', { k: r.host_key }) : ''), 'ok', 9000);
        }, '', {}, 'cable'),
        h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('save'), 'Enregistrer'))), null, 'calendar-clock'));

      // ---------------------------------------------------------- fichiers gardés sur l'appliance
      async function download(name) {
        const res = await fetch('/api/v1/appbackup/files/' + enc(name), { credentials: 'same-origin' });
        if (!res.ok) { let d = 'HTTP ' + res.status; try { d = (await res.json()).detail || d; } catch (_) { /* corps non JSON */ } throw new K.ApiError(res.status, d); }
        const u = URL.createObjectURL(await res.blob());
        const a = h('a', { href: u, download: name }); document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(u), 5000);
      }
      el.append(K.card('Fichiers gardés sur l\'appliance', K.table([
        { label: 'Fichier', render: (x) => h('span', { class: 'mono-sm' }, x.name) },
        { label: 'Origine', render: (x) => x.origin === 'manual' ? K.t('sauvegarde manuelle') : K.t('avant une restauration') },
        { label: 'Date', render: (x) => K.date(x.mtime) }, { label: 'Taille', render: (x) => K.bytes(x.size) },
        { label: '', render: (x) => h('div', { class: 'btn-row' }, K.btn('Télécharger', () => download(x.name), 'btn-sm', {}, 'download'),
          K.btn('Supprimer', async () => { await K.del('/api/v1/appbackup/files/' + enc(x.name)); K.refresh(); }, 'btn-sm btn-ghost', {}, 'trash-2')) },
      ], s.local || [], { compact: true, empty: 'Aucun fichier : les sauvegardes planifiées partent vers la destination.' }), null, 'folder'));

      // ---------------------------------------------------------- restauration
      const flow = K.abRestoreFlow({
        upload: (f) => K.abUpload('/api/v1/appbackup/upload', f, {}),
        list: s.destination ? () => K.post('/api/v1/appbackup/destination/files', {}) : null,
        fetch: (name) => K.post('/api/v1/appbackup/fetch', { name }),
        preview: (token, passphrase) => K.post('/api/v1/appbackup/restore/preview', { token, passphrase }),
        apply: async (token, passphrase, identity) => {
          const totp = await K.askTotp('Restaurer la sauvegarde', 'Tout l\'état de l\'appliance est remplacé par celui du fichier.');
          if (totp === null) return null;
          return K.post('/api/v1/appbackup/restore/apply', { token, passphrase, identity, totp: totp || null });
        },
      }, { onDone: (r) => { if (r.restart === 'service') K.abAfterRestart(el); } });
      el.append(K.card('Restaurer une sauvegarde', h('div', { class: 'form' },
        K.note('Contrôles : appli kastel, version inférieure ou égale à la version installée, phrase de passe, empreintes de l\'archive et de chaque élément. Les sessions en cours doivent être finies.', 'info'), flow), null, 'rotate-ccw'));
    }
  };

  function destLabel(d, repos) {
    if (d.type === 'smb') return '\\\\' + d.server + '\\' + d.share + (d.path ? '\\' + d.path.replace(/\//g, '\\') : '');
    if (d.type === 'nfs') return d.server + ':' + d.export + (d.path ? '/' + d.path : '');
    if (d.type === 'sftp') return 'sftp://' + d.username + '@' + d.server + ':' + d.port + '/' + (d.path || '');
    const r = (repos || []).find((x) => x.id === d.repository_id);
    return K.t('dépôt {n}', { n: r ? r.name : d.repository_id }) + ' › kastel-appbackup' + (d.path ? '/' + d.path : '');
  }
  K.abDestLabel = destLabel;
})();
