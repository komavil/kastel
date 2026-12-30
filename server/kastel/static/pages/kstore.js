/* SPDX-License-Identifier: AGPL-3.0-or-later
   kastel — nœuds kstore (0.6.2) : ajout d'un kstore par son adresse et un jeton d'API (empreinte du certificat
   confirmée puis épinglée ; cluster haute disponibilité : empreinte ET jeton propre du second nœud, les jetons n'étant
   pas répliqués entre les nœuds), fonctions qui paramètrent le nœud (dépôt de sauvegarde, coffre immuable, copie hors
   site, cible de reprise NFS / iSCSI / SMB, zone tampon NFS / SMB) avec aperçu avant validation (volume, partage,
   droits, plan du kstore, avertissements), contrôle de conformité, retrait guidé, mise à jour roulante. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const FN_ICON = { depot: 'database', immuable: 'lock', horssite: 'earth', reprise: 'rocket', tampon: 'inbox' };
  const FN_TEXTE = {
    depot: 'Volume et export NFS 4 dédiés, compte de service, dépôt kastel créé dessus (chiffré, dédupliqué).',
    immuable: 'Snapshots quotidiens gardés N jours sur le kstore ; kastel perd ensuite ses droits d\'administration (jeton Lecture) et garde seulement l\'écriture des sauvegardes.',
    horssite: 'Dépôt secondaire pour la règle 3-2-1 : volume, export NFS 4 et dépôt kastel chiffré.',
    reprise: 'Datastore NFS, cible iSCSI ou partage SMB 3 (Hyper-V) présenté aux hyperviseurs (restauration instantanée, tests en réseau isolé).',
    tampon: 'Espace temporaire rapide en NFS ou SMB (export vers bandes, restauration de fichiers), sans dépôt kastel.',
  };
  const PROTO = { nfs: 'NFS 4', iscsi: 'iSCSI', smb: 'SMB 3' };
  const PROTO_ICON = { nfs: 'folder-tree', iscsi: 'cable', smb: 'share-2' };
  const SRV = '/srv/kstore';
  const ETAT = { conforme: 'ok', active: 'ok', 'écart': 'warn', injoignable: 'danger', 'échec': 'danger', 'en préparation': 'pending', inconnu: 'off' };
  const etat = (s) => K.pill(s, ETAT[s] || 'off');
  const val = (i) => i.value.trim();
  const proto = (p) => PROTO[p] || p || '—';
  const mono = (s) => h('span', { class: 'mono-sm' }, s);
  const J30 = 30 * 86400;

  /* Texte d'un choix de protocole selon la fonction. */
  function protoTexte(fn, p) {
    if (p === 'iscsi') return K.t('LUN bloc (VMFS)');
    if (p === 'smb') return fn === 'reprise' ? K.t('partage Hyper-V : contrôle total pour le groupe AD des hôtes') : K.t('partage SMB masqué, sans invité');
    return fn === 'reprise' ? K.t('datastore NFS') : K.t('export NFS');
  }

  /* Accès présenté par une fonction : export NFS, partage SMB ou cible iSCSI. */
  function acces(fn, n) {
    if (fn.protocol === 'smb') return mono('\\\\' + n.data_host + '\\' + fn.name);
    if (fn.protocol === 'iscsi') return mono(fn.params.iqn || '—');
    return mono(n.data_host + ':' + SRV + '/' + fn.name);
  }

  /* Expiration d'un jeton : date, en alerte à moins de 30 jours. */
  function expiration(ts) {
    if (!ts) return K.t('sans expiration');
    const reste = ts - Date.now() / 1000;
    if (reste < 0) return K.pill(K.t('expiré le {d}', { d: K.date(ts) }), 'danger');
    return reste < J30 ? K.pill(K.date(ts), 'warn', 'clock') : K.date(ts);
  }
  const roleJeton = (r) => (r === 'admin' ? K.pill('Administrateur', 'info', 'shield-check') : K.pill('Lecture (coffre immuable)', 'acc', 'lock'));

  /* Ré-authentification d'une session locale ou AD (TOTP ou mot de passe) ; vide pour une session OIDC. */
  const reauthLocale = () => K.me && (K.me.source === 'local' || K.me.source === 'ad');
  const reauthVal = (ra) => (K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim()) || null;

  /* ------------------------------------------------------------------ ajout d'un nœud */
  function addNode() {
    const host = K.input({ autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Adresse du kstore' });
    const port = K.input({ type: 'number', value: '443', min: 1, max: 65535 });
    const jeton = K.input({ type: 'password', autocomplete: 'off', spellcheck: 'false' });
    const peerJeton = K.input({ type: 'password', autocomplete: 'off', spellcheck: 'false' });
    const peerOk = K.check('J\'ai comparé cette empreinte avec celle affichée par le second nœud.', false);
    const name = K.input({ autocomplete: 'off', maxlength: 63 });
    const site = K.input({ autocomplete: 'off', maxlength: 8 });
    const kip = K.input({ autocomplete: 'off' });
    const fpBox = h('div');
    const peerBox = h('div', { hidden: true });
    const ra = K.reauthField();
    let fp = null, peer = null;
    let btnAjout = null;
    const libelle = () => { if (btnAjout) K.add(K.clear(btnAjout), K.icon('check'), K.t(peer ? 'Ajouter le cluster' : 'Ajouter')); };
    const oublierPair = () => { peer = null; peerBox.hidden = true; K.clear(peerBox); peerJeton.value = ''; peerOk.input.checked = false; libelle(); };
    const probe = async () => {
      fp = null;
      oublierPair();
      if (!val(host)) { K.toast('Saisir l\'adresse du kstore.', 'error'); return; }
      K.add(K.clear(fpBox), K.loading('Lecture du certificat…'));
      try {
        const r = await K.post('/api/v1/kstore/probe', { host: val(host), port: Number(port.value) || 443 });
        fp = r.fingerprint;
        K.add(K.clear(fpBox), K.note(h('span', {}, K.t('Empreinte SHA-256 présentée par {h} : ', { h: val(host) }), h('div', { class: 'fp' }, fp),
          K.t('Comparer avec celle du kstore (kstore › Système › Certificat) avant de continuer : elle est épinglée et vérifiée à chaque connexion, avant l\'envoi du jeton.')), 'warn'));
      } catch (e) { K.add(K.clear(fpBox), K.note(e.detail || e.message, 'danger')); }
    };
    host.addEventListener('input', () => { if (fp) { fp = null; K.clear(fpBox); oublierPair(); } });
    const dessinePair = () => {
      peerBox.hidden = false;
      K.add(K.clear(peerBox), h('div', { class: 'kst-step' },
        h('h4', { class: 'kst-step-title' }, K.icon('git-merge'), K.t('Second nœud du cluster haute disponibilité : {h}', { h: peer.host })),
        K.note(h('span', {}, K.t('Empreinte SHA-256 présentée par {h} : ', { h: peer.host }), h('div', { class: 'fp' }, peer.fp),
          K.t('La comparer avec celle du second nœud (kstore › Système › Certificat, sur ce nœud).')), 'warn'),
        peerOk.el,
        K.field(K.t('Jeton d\'API créé sur {h}', { h: peer.host }), peerJeton, 'ks_… de rôle Administrateur, créé dans kstore › Accès › Jetons d\'API sur le second nœud lui-même.'),
        K.note(h('b', {}, K.t('Les jetons ne sont pas répliqués entre les nœuds : un jeton par nœud, créé sur chacun.')), 'info'),
        K.note('kastel suivra la bascule entre les deux nœuds ; les sauvegardes passent par l\'adresse flottante.', 'info')));
    };
    const envoyer = async () => {
      if (!fp) { K.toast('Lire et vérifier l\'empreinte d\'abord.', 'error'); return true; }
      if (!val(jeton)) { K.toast('Coller le jeton d\'API du kstore.', 'error'); jeton.focus(); return true; }
      if (peer) {
        if (!peerOk.input.checked) { K.toast('Confirmer l\'empreinte du second nœud.', 'error'); peerOk.input.focus(); return true; }
        if (!val(peerJeton)) { K.toast(K.t('Coller le jeton créé sur {h}.', { h: peer.host }), 'error'); peerJeton.focus(); return true; }
      }
      const body = { host: val(host), port: Number(port.value) || 443, token: val(jeton), fingerprint: fp,
        peer_fingerprint: peer ? peer.fp : null, peer_token: peer ? val(peerJeton) : null,
        name: val(name) || null, site: val(site) || null, kastel_address: val(kip) || null, totp: reauthLocale() ? reauthVal(ra) : null };
      try {
        const n = await K.post('/api/v1/kstore/nodes', body);
        K.toast(n.peer_host ? K.t('Cluster {n} ajouté : {a} et {b} (kstore {v}).', { n: n.name, a: n.host, b: n.peer_host, v: n.version })
          : K.t('Nœud {n} ajouté (kstore {v}).', { n: n.name, v: n.version }), 'ok');
        K.refresh();
      } catch (e) {
        if (e.status === 409 && e.data && e.data.peer_fingerprint) {
          const nouveau = !peer || peer.fp !== e.data.peer_fingerprint;
          peer = { host: e.data.peer_host, fp: e.data.peer_fingerprint };
          if (nouveau) { peerOk.input.checked = false; dessinePair(); }
          libelle();
          K.toast('Cluster haute disponibilité : confirmer le second nœud et coller son jeton.', 'info', 7000);
          setTimeout(() => peerBox.scrollIntoView({ block: 'nearest' }), 50);
          return true;
        }
        throw e;
      }
    };
    const m = K.modal('Ajouter un nœud kstore', h('div', { class: 'form' },
      K.note('Sur le kstore : Accès › Jetons d\'API › créer un jeton de rôle Administrateur (nom conseillé : kastel). kastel s\'en sert pour paramétrer le nœud selon sa fonction ; il est chiffré sur l\'appliance. Cluster haute disponibilité : un jeton sur chacun des deux nœuds.', 'info'),
      h('div', { class: 'search-hero' }, K.field('Adresse du kstore', host, 'Nom DNS ou adresse IP de management'), K.field('Port', port), K.btn('Lire l\'empreinte', probe, '', {}, 'fingerprint')),
      fpBox,
      K.field('Jeton d\'API du kstore', jeton, 'ks_… (affiché une seule fois par kstore)'),
      peerBox,
      K.advanced('Options', h('div', { class: 'form-grid' },
        K.field('Nom du nœud dans kastel', name, 'Vide : nom d\'hôte du kstore'),
        K.field('Site', site, 'Entre dans les noms : kastel-<fonction>-<site>-<nn>. Vide : lu dans le nom d\'hôte (ex. 01a).'),
        K.field('Adresse de kastel vue par le nœud', kip, 'Client NFS autorisé. Vide : adresse de l\'appliance sur la route vers le nœud.'))),
      reauthLocale() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), K.note('Confier un jeton Administrateur demande une ré-authentification.', 'info'), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Ajouter', kind: 'btn-primary', icon: 'check', action: envoyer }], { wide: true, icon: 'hard-drive', tone: 'infra' });
    btnAjout = m.foot.querySelector('.btn-primary');
  }

  /* ------------------------------------------------------------------ assistant : nouvelle fonction */
  function addFunction(n) {
    let prop = null;
    const ctx = { function: null };
    const f = {
      support: K.select([]), size: K.input({ type: 'number', min: 1 }),
      name: K.input({ autocomplete: 'off', maxlength: 31, spellcheck: 'false' }), retention: K.input({ type: 'number', min: 1, max: 1000, value: '30' }),
      clients: h('textarea', { class: 'input', rows: 2, spellcheck: 'false' }), initiators: h('textarea', { class: 'input', rows: 2, spellcheck: 'false' }),
      groups: h('textarea', { class: 'input', rows: 2, spellcheck: 'false' }),
      iqn: K.input({ autocomplete: 'off', spellcheck: 'false' }), alert: K.input({ type: 'number', min: 50, max: 99, value: '85' }),
      quota: K.select([['refquota', K.t('Données seules (refquota)')], ['quota', K.t('Snapshots compris (quota)')]], 'refquota'),
      reserve: K.input({ type: 'number', min: 1 }),
      pass: K.input({ type: 'password', autocomplete: 'new-password' }), pass2: K.input({ type: 'password', autocomplete: 'new-password' }),
    };
    const zfsDataset = () => /^zpool:/.test(f.support.value) && ctx.protocol !== 'iscsi';
    const corps = () => ({ function: ctx.function, protocol: ctx.protocol || null, support: f.support.value || null, size_gib: f.size.value ? Number(f.size.value) : null,
      name: val(f.name) || null, retention_days: ctx.function === 'immuable' ? Number(f.retention.value) || null : null,
      clients: ctx.function === 'reprise' && ctx.protocol === 'nfs' ? K.lines(f.clients.value) : [],
      initiators: ctx.protocol === 'iscsi' ? K.lines(f.initiators.value) : [], iqn: ctx.protocol === 'iscsi' ? (val(f.iqn) || null) : null,
      smb_principals: ctx.protocol === 'smb' ? K.lines(f.groups.value) : [],
      quota_mode: zfsDataset() ? f.quota.value : null, reserve_gib: zfsDataset() && f.reserve.value ? Number(f.reserve.value) : null,
      alert_pct: Number(f.alert.value) || null, passphrase: f.pass.value || null });
    const estDepot = () => prop && prop.functions[ctx.function] && prop.functions[ctx.function].depot;
    K.wizard({ title: K.t('Nouvelle fonction sur {n}', { n: n.name }), icon: 'hard-drive', tone: 'infra', ctx,
      steps: [
        { title: 'Fonction', lead: 'La fonction paramètre le nœud : kastel crée lui-même le volume, l\'export, le partage ou la cible, le compte de service et, selon le cas, le dépôt.',
          render() {
            const wrap = h('div', {}, K.loading());
            K.get('/api/v1/kstore/nodes/' + enc(n.id) + '/proposal').then((p) => {
              prop = p;
              const immuableIci = p.existing.includes('immuable');
              const items = Object.entries(p.functions).map(([k, v]) => ({ value: k, icon: FN_ICON[k], tone: k === 'immuable' ? 'danger' : 'infra', title: K.t(v.label),
                text: K.t(FN_TEXTE[k]) + ' ' + K.t('Protocoles : {p}.', { p: v.protocoles.map(proto).join(', ') }),
                disabled: immuableIci || (k === 'immuable' && p.existing.length > 0) }));
              K.add(K.clear(wrap), 
                immuableIci ? K.note('Ce nœud est un coffre immuable : aucune autre fonction possible.', 'warn') : null,
                p.existing.length && !immuableIci ? K.note('Un coffre immuable est toujours seul sur son nœud : il se crée sur un kstore sans autre fonction.', 'info') : null,
                K.choices(items, ctx.function, (v) => { ctx.function = v; }));
            }).catch((e) => K.add(K.clear(wrap), K.note(e.detail || e.message, 'danger')));
            return wrap;
          },
          collect(c, retour) { if (retour) return undefined; return c.function ? undefined : K.t('Choisir une fonction.'); } },
        { title: 'Paramètres',
          render(c) {
            const def = prop.functions[c.function];
            const avant = f.support.value;
            K.clear(f.support);
            for (const s of prop.supports) {
              const libre = s.free ? ' · ' + K.t('{f} libres', { f: K.bytes(s.free) }) : '';
              const ok = c.function !== 'immuable' || s.snapshots;
              f.support.append(h('option', { value: s.id, disabled: !ok, selected: s.id === avant }, (s.kind === 'zpool' ? K.t('pool ZFS') : K.t('groupe LVM')) + ' ' + s.name + libre + (ok ? '' : ' — ' + K.t('sans snapshots'))));
            }
            if (!f.name.value || /^kastel-/.test(f.name.value)) f.name.value = prop.names[c.function];
            if (!f.iqn.value) f.iqn.value = prop.iqn[c.function];
            const protos = def.protocoles;
            c.protocol = c.protocol && protos.includes(c.protocol) ? c.protocol : protos[0];
            const champs = h('div', { class: 'form' });
            const dessine = () => {
              const zfs = zfsDataset();
              K.add(K.clear(champs), 
                h('div', { class: 'form-grid' }, K.field('Support', f.support, 'Pool ZFS ou groupe LVM déclaré sur le kstore.'),
                  K.field('Taille (Gio)', f.size, zfs ? 'Dataset ZFS : quota, vide = sans limite.' : 'Volume LVM ou volume bloc iSCSI : requise.')),
                K.field('Nom', f.name, 'Proposé : kastel-<fonction>-<site>-<nn>, minuscules. Le même nom sert au volume, à l\'export, au partage ou à la cible, au dépôt kastel et au schéma.'),
                c.function === 'immuable' ? K.field('Rétention verrouillée (jours)', f.retention, 'Snapshots quotidiens gardés ce nombre de jours sur le kstore ; kastel ne pourra ni la réduire ni supprimer un snapshot.') : null,
                c.function === 'reprise' && c.protocol === 'nfs' ? K.field('Hyperviseurs autorisés', f.clients, 'Adresses ou réseaux CIDR des hôtes qui montent le datastore, un par ligne.') : null,
                c.protocol === 'iscsi' ? [K.field('Initiateurs (IQN des hyperviseurs)', f.initiators, 'Un par ligne ; authentification CHAP par le compte de service.'), K.field('Nom de la cible (IQN)', f.iqn)] : null,
                c.protocol === 'smb' ? K.field(c.function === 'reprise' ? 'Groupes autorisés (requis)' : 'Groupes autorisés',
                  f.groups, 'Un par ligne : groupe local ou DOMAINE\\groupe (ex. EXEMPLE\\hotes-hyperv). Un compte ordinateur (hôte Hyper-V, nom en « $ ») se donne par un groupe AD qui le contient. Le compte de service de kastel a toujours l\'accès.') : null,
                c.protocol === 'smb' && c.function === 'reprise' ? K.note('Hyper-V sur SMB exige le contrôle total pour les comptes ordinateur des hôtes : donner le groupe AD qui les contient. Le kstore doit être joint au domaine.', 'info') : null,
                K.advanced('Options', h('div', { class: 'form' },
                  zfs ? h('div', { class: 'form-grid' },
                    K.field('Quota', f.quota, 'Données seules : les snapshots ne réduisent pas la place du partage. Snapshots compris : taille requise.'),
                    K.field('Réservation (Gio)', f.reserve, 'Place garantie sur le pool, prise sur les autres volumes. Vide : aucune.'))
                    : K.note('Quota avec snapshots et réservation : dataset ZFS seulement (pas de zvol ni de LVM).', 'info'),
                  K.field('Alerte de remplissage (%)', f.alert, 'kastel alerte aussi quand la date de remplissage estimée est à moins de 30 jours.'))),
                estDepot() ? h('div', { class: 'form-grid' }, K.field('Phrase de passe du dépôt', f.pass, 'Chiffre la clé du dépôt. Sans elle, les sauvegardes sont illisibles : la conserver hors de l\'appliance.'), K.field('Confirmation', f.pass2)) : null);
            };
            // coffre immuable sur dataset ZFS : snapshots compris dans le quota par défaut (sauf choix déjà fait)
            if (!f.quota.dataset.touche) f.quota.value = c.function === 'immuable' ? 'quota' : 'refquota';
            f.quota.onchange = () => { f.quota.dataset.touche = '1'; };
            f.support.onchange = dessine;
            dessine();
            return h('div', {}, protos.length > 1 ? K.field('Protocole', K.choices(protos.map((p) => ({ value: p, icon: PROTO_ICON[p], title: proto(p), text: protoTexte(c.function, p) })), c.protocol, (v) => { c.protocol = v; dessine(); })) : null, champs);
          },
          collect(c, retour) {
            if (retour) return undefined;
            if (c.protocol === 'smb' && c.function === 'reprise' && !K.lines(f.groups.value).length) return K.t('Cible de reprise SMB : donner le groupe AD des hôtes Hyper-V.');
            if (zfsDataset() && f.quota.value === 'quota' && !f.size.value) return K.t('Quota snapshots compris : taille requise.');
            if (zfsDataset() && f.reserve.value && f.size.value && Number(f.reserve.value) > Number(f.size.value)) return K.t('Réservation : 1 Gio à la taille du volume.');
            if (estDepot() && f.pass.value.length < 12) return K.t('Phrase de passe du dépôt : 12 caractères minimum.');
            if (estDepot() && f.pass.value !== f.pass2.value) return K.t('Les phrases de passe diffèrent.');
            return undefined;
          } },
        { title: 'Aperçu', lead: 'Rien n\'est encore fait sur le kstore. Relire puis valider : kastel applique ce plan, journalisé dans kastel et sur le kstore.',
          render(c) {
            const wrap = h('div', {}, K.loading('Calcul du plan sur le kstore…'));
            K.post('/api/v1/kstore/nodes/' + enc(n.id) + '/functions/preview', corps()).then((a) => {
              c.ok = true;
              K.add(K.clear(wrap), apercu(a));
            }).catch((e) => { c.ok = false; K.add(K.clear(wrap), K.note(e.detail || e.message, 'danger')); });
            return wrap;
          },
          collect(c, retour) { if (retour) return undefined; return c.ok ? undefined : K.t('Corriger les paramètres (étape précédente).'); } },
      ],
      finish: [{ label: 'Valider et paramétrer', kind: 'btn-primary', icon: 'check', action: async () => {
        const totp = await K.askTotp('Valider et paramétrer', 'Un partage ou une cible du kstore sera ouvert aux clients de l\'aperçu.');
        if (totp === null) return true;
        const r = await K.post('/api/v1/kstore/nodes/' + enc(n.id) + '/functions', Object.assign(corps(), { totp }));
        K.watchSession(r.session, K.t('Paramétrage de {n}', { n: r.name }), { icon: 'hard-drive' }).then(() => K.refresh());
      } }] });
  }

  /* Volume tel qu'il sera créé sur le kstore. */
  function volumeTexte(v) {
    if (!v) return '—';
    const kind = { dataset: K.t('dataset ZFS'), zvol: K.t('volume bloc ZFS (zvol)'), lvm: K.t('volume logique LVM') }[v.kind] || v.kind;
    const bits = [kind, v.size_gib ? K.t('{n} Gio', { n: v.size_gib }) : K.t('sans limite')];
    if (v.compression) bits.push(K.t('compression {c}', { c: v.compression }));
    bits.push(v.dedup ? K.t('déduplication active') : K.t('sans déduplication'));
    if (v.thin === true) bits.push(K.t('provisionnement fin'));
    return bits.join(' · ');
  }
  const quotaTexte = (q) => (q === 'quota' ? K.t('snapshots compris (quota)') : q === 'refquota' ? K.t('données seules (refquota)') : null);

  /* Aperçu lisible : avertissements en tête, puis identité, accès, volume, droits, plan du kstore. */
  function apercu(a) {
    const p = a.params || {};
    const v = a.volume || {};
    const avert = (a.warnings || []).slice();
    return h('div', { class: 'kst-preview' },
      a.function === 'immuable' ? K.note(h('b', {}, K.t('Après validation, kastel n\'aura plus de droits d\'administration sur ce nœud : toute réduction de la rétention se fera sur le kstore lui-même, en mode maintenance.')), 'warn') : null,
      avert.length ? K.note(h('div', {}, h('b', {}, K.plural(avert.length, 'avertissement', 'avertissements')),
        h('ul', { class: 'plain kst-warnings' }, avert.map((x) => h('li', {}, h('b', {}, K.t(x)))))), 'warn') : null,
      (a.confirm || []).length ? K.note(h('div', {}, h('b', {}, K.t('Le plan du kstore demande une confirmation pour : ')), a.confirm.join(', ')), 'danger') : null,
      h('div', { class: 'kst-preview-grid' },
        K.dsection('Fonction', FN_ICON[a.function] || 'hard-drive', K.summary([['Fonction', K.t(a.label)], ['Nom', h('code', {}, a.name)],
          ['Protocole', h('span', {}, K.icon(PROTO_ICON[a.protocol] || 'hard-drive'), ' ', proto(a.protocol))],
          a.export ? ['Export', mono(a.export)] : null, a.share ? ['Partage', mono(a.share)] : null, p.iqn ? ['Cible', mono(p.iqn)] : null,
          p.initiators && p.initiators.length ? ['Initiateurs', mono(p.initiators.join(', '))] : null,
          p.clients && p.clients.length ? ['Hyperviseurs', mono(p.clients.join(', '))] : null,
          p.smb_principals && p.smb_principals.length ? ['Groupes autorisés', mono(p.smb_principals.join(', '))] : null,
          p.retention_days ? ['Rétention', K.t('{n} jours (snapshots quotidiens)', { n: p.retention_days })] : null,
          a.repository ? ['Dépôt kastel', a.repository] : null, ['Compte de service', h('code', {}, a.service_account)]])),
        K.dsection('Volume', 'hard-drive', K.summary([['Support', a.support], ['Volume', volumeTexte(v)],
          v.quota ? ['Quota', quotaTexte(v.quota)] : null,
          ['Réservation', v.reserve_gib ? K.t('{n} Gio garantis', { n: v.reserve_gib }) : K.t('aucune')],
          p.alerte_pct ? ['Alerte de remplissage', p.alerte_pct + ' %'] : null]))),
      K.dsection('Droits', 'shield-check', h('ul', { class: 'plain' }, (a.rights || []).map((x) => h('li', {}, x)))),
      K.dsection('Plan de kstore', 'list-checks', a.plan && a.plan.length ? h('ol', { class: 'kst-plan' }, a.plan.map((x) => h('li', {}, x))) : h('p', { class: 'muted' }, 'Rien à changer.')));
  }

  /* ------------------------------------------------------------------ actions */
  async function check(n) {
    const r = await K.post('/api/v1/kstore/nodes/' + enc(n.id) + '/check');
    K.toast(K.t('Contrôle de {n} : {s}.', { n: r.name, s: K.t(r.state) }), r.state === 'conforme' ? 'ok' : 'error');
    K.refresh();
  }

  async function repair(fn) {
    const r = await K.post('/api/v1/kstore/functions/' + enc(fn.id) + '/repair');
    K.watchSession(r.session, K.t('Rétablissement de {n}', { n: fn.name }), { icon: 'hard-drive' }).then(() => K.refresh());
  }

  function changer(fn, n) {
    const msg = h('div', {},
      K.summary([['Nœud', n.name], ['Fonction', K.t(fn.label)], ['Nom', h('code', {}, fn.name)], ['Protocole', proto(fn.protocol)], ['Accès', acces(fn, n)]]),
      fn.points ? K.note(K.t('{p} point(s) de restauration dans le dépôt {n} : les supprimer ou les laisser expirer avant de changer la fonction.', { p: fn.points, n: fn.name }), 'danger') : null,
      fn.function === 'immuable' ? K.note('Coffre immuable : impossible tant que la rétention court. Ensuite, kastel n\'ayant plus de droits d\'administration, l\'export se retire sur le kstore lui-même.', 'warn') : null,
      K.note(fn.protocol === 'smb' ? 'Le volume et ses données restent sur le kstore, ainsi que le compte de service ; le partage SMB, la politique de snapshots et l\'accès SMB du compte (s\'il ne sert plus) sont retirés.'
        : 'Le volume et ses données restent sur le kstore, ainsi que le compte de service ; seuls l\'export ou la cible, la politique de snapshots et le dépôt kastel (vide) sont retirés.', 'info'));
    K.modal(K.t('Changer la fonction de {n}', { n: fn.name }), msg, [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Retirer cette fonction…', kind: 'btn-danger', icon: 'trash-2', action: () => {
        K.confirmDanger('Retirer la fonction', K.t('La fonction {f} ({p}) est retirée du nœud {n} ; une nouvelle fonction pourra ensuite être choisie.', { f: K.t(fn.label), p: proto(fn.protocol), n: n.name }), fn.name, async (_, totp) => {
          const r = await K.post('/api/v1/kstore/functions/' + enc(fn.id) + '/remove', { totp: totp || null });
          K.refresh();
          apresRetrait(r, fn, n);
        });
      } }], { icon: 'git-compare-arrows', tone: 'infra' });
  }

  /* Après le retrait d'une fonction : ce qui reste sur le kstore, et la suite. */
  function apresRetrait(r, fn, n) {
    const garde = r.kept_on_node || [];
    const body = h('div', { class: 'form' },
      K.note(r.removed_on_node ? K.t('Fonction {f} retirée du nœud {n}.', { f: K.t(fn.label), n: n.name }) : K.t(r.note || 'Fonction retirée.'), r.removed_on_node ? 'ok' : 'warn'),
      garde.length ? K.note(h('div', {}, h('b', {}, K.t('Restent sur le kstore (rien n\'est effacé) :')),
        h('ul', { class: 'plain' }, garde[0] ? h('li', {}, K.t('volume {v} et ses données', { v: garde[0] })) : null,
          garde[1] ? h('li', {}, K.t('compte de service {c}', { c: garde[1] })) : null),
        K.t('Les supprimer sur le kstore lui-même s\'ils ne servent plus (la suppression s\'y confirme).')), 'info') : null);
    K.modal('Fonction retirée', body, [
      { label: 'Fermer', kind: 'btn-ghost' },
      r.removed_on_node && n.admin_rights ? { label: 'Choisir une nouvelle fonction…', kind: 'btn-primary', icon: 'plus', action: () => { setTimeout(() => addFunction(n), 50); } } : null,
    ].filter(Boolean), { icon: 'circle-check', tone: 'infra' });
  }

  /* Secret d'accès côté hyperviseur : CHAP (iSCSI) ou mot de passe SMB du compte de service. */
  async function secret(fn) {
    const smb = fn.protocol === 'smb';
    const titre = smb ? 'Mot de passe SMB du compte de service' : 'Secret CHAP de la cible';
    const totp = await K.askTotp(titre, smb ? 'Pour monter le partage depuis un hôte hors domaine ou un outil de copie. L\'affichage est inscrit au journal d\'audit.'
      : 'À saisir dans l\'initiateur iSCSI des hyperviseurs. L\'affichage est inscrit au journal d\'audit.');
    if (totp === null) return;
    const r = await K.post('/api/v1/kstore/functions/' + enc(fn.id) + '/secret', { totp: totp || null });
    const copie = (txt) => K.btn('Copier', async () => { try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'error'); } }, 'btn-sm', {}, 'copy');
    K.modal(titre, h('div', { class: 'form' }, K.summary(smb
      ? [['Partage', mono(r.share)], ['Utilisateur', h('code', {}, document.createTextNode(r.user))], ['Mot de passe', h('span', { class: 'kst-secret' }, h('code', {}, document.createTextNode(r.secret)), copie(r.secret))]]
      : [['Cible', mono(r.iqn)], ['Utilisateur CHAP', h('code', {}, document.createTextNode(r.user))], ['Secret', h('span', { class: 'kst-secret' }, h('code', {}, document.createTextNode(r.secret)), copie(r.secret))]]),
    K.note(h('b', {}, K.t('Ne pas le recopier dans un ticket ni un courriel : il donne accès aux données du volume.')), 'warn')),
    [{ label: 'Fermer', kind: 'btn-ghost' }], { icon: 'key-round', tone: 'infra' });
  }

  async function maj(n) {
    const wait = K.modal(K.t('Mise à jour de {n}', { n: n.name }), K.loading(), [], { icon: 'circle-arrow-up', tone: 'infra' });
    let r;
    try { r = await K.get('/api/v1/kstore/nodes/' + enc(n.id) + '/update'); } catch (e) { wait.close(); K.err(e); return; }
    wait.close();
    const lc = r.last_check || {};
    const body = h('div', { class: 'form' },
      K.summary([['Version installée', r.version], ['Dernière vérification du nœud', lc.ts ? K.date(lc.ts) : (r.last_check_error || '—')],
        ['Mise à jour disponible', (lc.kstore && (lc.kstore.available || lc.kstore.version)) || K.t('aucune connue')],
        r.cluster_update ? ['Mise à jour du cluster', h('pre', { class: 'pre' }, JSON.stringify(r.cluster_update, null, 2))] : null]),
      K.note(n.peer_host ? 'Cluster haute disponibilité : « Mettre à jour le cluster » de kstore met à jour un nœud à la fois (passif d\'abord, bascule contrôlée). kastel lance l\'essai à blanc ; le lancement réel demande une ré-authentification sur le kstore lui-même (un jeton d\'API n\'y est jamais admis).'
        : 'Nœud seul : la mise à jour se lance depuis le kstore (Mises à jour).', 'info'));
    K.modal(K.t('Mise à jour de {n}', { n: n.name }), body, [
      { label: 'Fermer', kind: 'btn-ghost' },
      n.peer_host && n.admin_rights ? { label: 'Essai à blanc', kind: '', icon: 'list-checks', close: false, action: async () => {
        const e = await K.post('/api/v1/kstore/nodes/' + enc(n.id) + '/update/dry-run');
        K.toast(e.ok ? K.t('Essai à blanc : contrôles préalables réussis.') : K.t('Essai à blanc : contrôle(s) en échec, voir le kstore.'), e.ok ? 'ok' : 'error', 9000);
        return true;
      } } : null,
      { label: 'Ouvrir kstore', kind: 'btn-primary', icon: 'external-link', action: () => { window.open(r.url, '_blank', 'noopener'); } },
    ].filter(Boolean), { wide: true, icon: 'circle-arrow-up', tone: 'infra' });
  }

  function edit(n) {
    const site = K.input({ value: n.site, maxlength: 8 });
    const kip = K.input({ value: n.kastel_address });
    const ra = K.reauthField();
    const noeuds = (n.tokens && n.tokens.length ? n.tokens : [{ host: n.host, expires: n.token_expires }]).map((t) => {
      const actuelle = t.host === n.host ? n.fingerprint : n.peer_fingerprint;
      const x = { t, actuelle, nouvelle: null, inp: K.input({ type: 'password', autocomplete: 'off', spellcheck: 'false' }), box: h('div'),
        ok: K.check('Épingler cette nouvelle empreinte (comparée avec celle du kstore).', false) };
      x.relire = async () => {
        x.nouvelle = null; x.ok.input.checked = false;
        K.clear(x.box).append(K.loading('Lecture du certificat…'));
        try {
          const r = await K.post('/api/v1/kstore/probe', { host: t.host, port: n.port });
          if (r.fingerprint === actuelle) { K.clear(x.box).append(K.note(K.t('{h} présente toujours le certificat épinglé.', { h: t.host }), 'ok')); return; }
          x.nouvelle = r.fingerprint;
          K.clear(x.box).append(K.note(h('span', {}, h('b', {}, K.t('{h} présente un autre certificat que celui épinglé.', { h: t.host })), h('div', { class: 'fp' }, x.nouvelle),
            K.t('Le comparer avec celui du kstore (kstore › Système › Certificat) : un certificat inattendu peut signaler une interception.')), 'warn'), x.ok.el);
        } catch (e) { K.clear(x.box).append(K.note(e.detail || e.message, 'danger')); }
      };
      return x;
    });
    const sensible = () => noeuds.some((x) => val(x.inp) || (x.nouvelle && x.ok.input.checked));
    K.modal(K.t('Modifier {n}', { n: n.name }), h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('Site', site, 'Pour les prochains noms proposés.'), K.field('Adresse de kastel vue par le nœud', kip, 'Client NFS des nouvelles fonctions.')),
      h('div', { class: 'sep' }),
      h('h4', { class: 'kst-step-title' }, K.icon('fingerprint'), K.t('Certificat épinglé')),
      K.note('Après un renouvellement du certificat du kstore, relire son empreinte puis l\'épingler de nouveau : kastel refuse sinon toute connexion.', 'info'),
      noeuds.map((x) => h('div', { class: 'kst-pin' }, h('div', { class: 'kst-pin-head' }, mono(x.t.host), K.btn('Relire l\'empreinte', x.relire, 'btn-sm', {}, 'fingerprint')), x.box)),
      n.admin_rights ? [
        h('div', { class: 'sep' }),
        h('h4', { class: 'kst-step-title' }, K.icon('key-round'), K.t('Remplacer un jeton d\'API')),
        n.peer_host ? K.note('Un jeton par nœud : chacun se crée sur le nœud lui-même (rôle Administrateur), les jetons ne sont pas répliqués entre les nœuds.', 'info') : null,
        noeuds.map((x) => K.field(K.t('Nouveau jeton pour {h}', { h: x.t.host }), x.inp, K.t('Jeton actuel : expire {e}. Vide : inchangé. L\'ancien jeton est supprimé sur le kstore.', { e: x.t.expires ? K.date(x.t.expires) : K.t('jamais') })))]
        : K.note('Coffre immuable : le jeton Lecture de kastel ne se remplace pas depuis kastel.', 'info'),
      reauthLocale() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), K.note('Remplacer un jeton ou épingler un certificat demande une ré-authentification.', 'info'), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        const b = { site: val(site), kastel_address: val(kip) };
        for (const x of noeuds) {
          const premier = x.t.host === n.host;
          if (val(x.inp)) b[premier ? 'token' : 'peer_token'] = val(x.inp);
          if (x.nouvelle && x.ok.input.checked) b[premier ? 'fingerprint' : 'peer_fingerprint'] = x.nouvelle;
        }
        if (sensible()) b.totp = reauthVal(ra);
        const r = await K.put('/api/v1/kstore/nodes/' + enc(n.id), b);
        if (r.old_token_kept_on && r.old_token_kept_on.length) K.toast(K.t('Nœud enregistré ; ancien jeton de kastel à supprimer à la main sur {h} (kstore › Accès › Jetons d\'API).', { h: r.old_token_kept_on.join(', ') }), 'warn', 12000);
        else K.toast('Nœud enregistré.', 'ok');
        K.refresh();
      } }], { wide: true, icon: 'pencil', tone: 'infra' });
  }

  function retirerNoeud(n) {
    const hotes = [n.host, n.peer_host].filter(Boolean).join(', ');
    const msg = h('div', {},
      K.t(n.peer_host ? 'kastel oublie le cluster {n} et supprime son jeton sur chacun des deux nœuds ({h}) là où il en a encore le droit.'
        : 'kastel oublie le nœud {n} et supprime son jeton sur le kstore ({h}) s\'il en a encore le droit.', { n: n.name, h: hotes }),
      n.functions.length ? h('div', {}, h('b', {}, K.t('Retirer d\'abord ses fonctions ({c}).', { c: n.functions.length }))) : null);
    K.confirmDanger('Retirer le nœud kstore', msg, n.name, async (_, totp) => {
      const r = await K.api('DELETE', '/api/v1/kstore/nodes/' + enc(n.id), { totp: totp || null });
      K.refresh();
      const reste = r.remaining_on || [];
      if (!reste.length) { K.toast(K.t('Nœud retiré, jeton supprimé sur {h}.', { h: (r.revoked_on || []).join(', ') || n.host }), 'ok', 9000); return; }
      K.modal('Nœud retiré', h('div', { class: 'form' },
        (r.revoked_on || []).length ? K.note(K.t('Jeton de kastel supprimé sur {h}.', { h: r.revoked_on.join(', ') }), 'ok') : null,
        K.note(h('div', {}, h('b', {}, K.t('Jeton de kastel à supprimer à la main sur :')), h('ul', { class: 'plain' }, reste.map((x) => h('li', {}, mono(x)))),
          K.t('Sur chacun : kstore › Accès › Jetons d\'API › supprimer le jeton « kastel ».')), 'warn')),
      [{ label: 'Fermer', kind: 'btn-ghost' }], { icon: 'key-round', tone: 'infra' });
    });
  }

  /* ------------------------------------------------------------------ affichage */
  function fnRow(fn, n) {
    const u = fn.usage;
    const pct = u && u.size ? K.pct(u.used, u.size) : null;
    const p = fn.params || {};
    const pres = fn.full_at && fn.full_at - Date.now() / 1000 < J30;
    return h('div', { class: 'card kst-fn', id: 'kst-fn-' + fn.id },
      h('div', { class: 'card-head' }, K.icon(FN_ICON[fn.function] || 'hard-drive'), h('h3', { class: 'card-title' }, K.t(fn.label)),
        h('div', { class: 'card-actions' }, K.pill(proto(fn.protocol), 'info', PROTO_ICON[fn.protocol] || false), etat(fn.state))),
      h('div', { class: 'card-body' },
        K.summary([['Nom', h('code', {}, fn.name)], [fn.protocol === 'smb' ? 'Partage' : fn.protocol === 'iscsi' ? 'Cible' : 'Export', acces(fn, n)], ['Support', fn.support],
          ['Taille', fn.size_gib ? K.t('{n} Gio', { n: fn.size_gib }) : K.t('sans limite')],
          p.quota_mode ? ['Quota', quotaTexte(p.quota_mode)] : null, p.reserve_gib ? ['Réservation', K.t('{n} Gio garantis', { n: p.reserve_gib })] : null,
          p.retention_days ? ['Rétention verrouillée', K.t('{n} jours', { n: p.retention_days })] : null,
          fn.repository ? ['Dépôt kastel', h('a', { href: '#/repositories' }, fn.repository)] : null, fn.repository ? ['Points', String(fn.points)] : null,
          p.clients && p.clients.length ? ['Hyperviseurs', mono(p.clients.join(', '))] : null,
          p.smb_principals && p.smb_principals.length ? ['Groupes autorisés', mono(p.smb_principals.join(', '))] : null,
          ['Compte de service', h('code', {}, fn.service_account)],
          ['Occupation', pct === null ? '—' : h('span', { class: 'kst-usage' }, K.bar(pct), ' ', K.t('{u} sur {t} ({p} %)', { u: K.bytes(u.used), t: K.bytes(u.size), p: pct }).replace(/ %/g, '\u00a0%'))],
          ['Remplissage estimé', fn.full_at ? (pres ? K.pill(K.date(fn.full_at), 'warn', 'clock') : K.date(fn.full_at)) : K.t('pas de croissance mesurée')], ['Contrôlé le', fn.checked ? K.date(fn.checked) : '—']]),
        fn.error ? K.note(fn.error, 'danger') : null,
        fn.gaps.length ? K.note(h('div', {}, h('b', {}, K.plural(fn.gaps.length, 'écart avec la configuration voulue', 'écarts avec la configuration voulue')),
          h('ul', { class: 'plain' }, fn.gaps.map((g) => h('li', {}, g)))), 'warn') : null,
        K.can('admin') ? h('div', { class: 'btn-row' },
          n.admin_rights && (fn.gaps.length || fn.state === 'échec') ? K.btn('Rétablir', () => repair(fn), '', {}, 'wand-sparkles') : null,
          fn.protocol === 'iscsi' && fn.chap_set ? K.btn('Secret CHAP…', () => secret(fn), '', {}, 'key-round') : null,
          fn.protocol === 'smb' && fn.smb_set ? K.btn('Afficher le mot de passe SMB…', () => secret(fn), '', {}, 'key-round') : null,
          K.btn('Changer de fonction…', () => changer(fn, n), '', {}, 'git-compare-arrows')) : null));
  }

  /* Tableau des fonctions du nœud (vue d'ensemble), le détail suit en cartes. */
  function fnTable(n) {
    const aller = (fn) => (e) => { e.preventDefault(); const c = document.getElementById('kst-fn-' + fn.id); if (c) c.scrollIntoView({ block: 'start', behavior: 'smooth' }); };
    return K.table([
      { label: 'Nom', render: (fn) => h('a', { href: '#kst-fn-' + fn.id, class: 'kst-fn-link', title: K.t(fn.label), onclick: aller(fn) }, K.icon(FN_ICON[fn.function] || 'hard-drive'), h('code', {}, fn.name)) },
      { label: 'Protocole', render: (fn) => proto(fn.protocol) },
      { label: 'État', render: (fn) => etat(fn.state) },
    ], n.functions, { compact: true });
  }

  /* Jetons d'API de kastel : un par nœud (rôle, expiration), en liste (panneau de détail étroit). */
  function tokTable(n) {
    const toks = n.tokens && n.tokens.length ? n.tokens : [{ host: n.host, role: n.token_role, expires: n.token_expires }];
    return h('div', {},
      h('ul', { class: 'kst-toks' }, toks.map((t) => h('li', { class: 'kst-tok' },
        h('div', { class: 'kst-tok-host' }, K.icon('server'), mono(t.host), n.ha.active_host === t.host ? K.pill('actif', 'ok', false) : null),
        h('div', { class: 'kst-tok-meta' }, roleJeton(t.role), h('span', { class: 'kst-tok-exp' }, K.t('Expiration'), K.lang === 'fr' ? '\u00a0: ' : ': ', t.set === false ? K.pill('jeton absent', 'danger') : expiration(t.expires)))))),
      n.peer_host ? h('p', { class: 'muted kst-hint' }, K.t('Un jeton par nœud, créé sur chacun : les jetons ne sont pas répliqués entre les nœuds.')) : null);
  }

  K.pages.kstore = {
    title: 'Nœuds kstore',
    async render(el) {
      const d = await K.get('/api/v1/kstore/nodes');
      el.append(K.tabs(K.REPO_TABS, 'kstore'));
      el.append(K.pageHead(null, 'Les kstore que kastel paramètre selon leur fonction : dépôt de sauvegarde, coffre immuable, copie hors site, cible de reprise, zone tampon. kastel crée volume, export, partage ou cible et compte de service, puis contrôle le nœud toutes les 15 minutes.',
        [K.can('admin') ? K.btn('Ajouter un nœud kstore', addNode, 'btn-primary', {}, 'plus') : null]));
      if (d.recommended) el.append(K.note(K.t('Dépôt conseillé pour un nouveau SLA : {r} ({f} libres{d}).', { r: d.recommended.repository, f: K.bytes(d.recommended.free),
        d: d.recommended.full_at ? K.t(', plein vers le {x}', { x: K.date(d.recommended.full_at) }) : '' }), 'info'));
      K.master(el, {
        search: false,
        groups: [{ key: 'k', title: 'Nœuds kstore', icon: 'hard-drive', items: d.nodes, id: (n) => n.id, cols: 3,
          empty: K.empty('hard-drive', 'Aucun nœud kstore', 'Ajouter un kstore : kastel y crée lui-même partages, cibles et dépôts selon la fonction choisie.', K.can('admin') ? [K.btn('Ajouter un nœud kstore', addNode, 'btn-primary', {}, 'plus')] : null, true),
          row: (n) => ({ icon: n.functions.some((f) => f.function === 'immuable') ? 'lock' : n.peer_host ? 'git-merge' : 'hard-drive', tone: 'infra', name: n.name, sub: n.host + (n.peer_host ? ' + ' + n.peer_host : ''),
            cols: [['Protocoles', n.functions.length ? [...new Set(n.functions.map((f) => proto(f.protocol)))].join(', ') : K.t('aucune fonction')],
              ['Version', n.version || '—']],
            end: [n.peer_host ? K.pill('HA', 'info', 'git-merge') : null, etat(n.state)].filter(Boolean) }) }],
        detail(n) {
          return { icon: n.peer_host ? 'git-merge' : 'hard-drive', tone: 'infra', title: n.name, sub: n.host + ':' + n.port + (n.peer_host ? ' + ' + n.peer_host : ''),
            status: [etat(n.state), n.ha.cluster ? K.pill(K.t('cluster {c}', { c: n.ha.cluster }), 'info', 'git-merge') : null,
              n.admin_rights ? null : K.pill('droits d\'administration retirés', 'acc', 'lock')],
            body: h('div', {},
              n.last_error ? K.note(n.last_error, 'danger') : null,
              n.gaps.length ? K.note(h('div', {}, h('b', {}, K.plural(n.gaps.length, 'écart avec la configuration voulue', 'écarts avec la configuration voulue')),
                h('ul', { class: 'plain' }, n.gaps.map((g) => h('li', {}, g)))), 'warn') : null,
              K.summary([['Version de kstore', n.version], ['Système immuable', n.immutable_os ? K.t('oui') : K.t('non')], ['Empreinte SHA-256', h('span', { class: 'fp' }, n.fingerprint)],
                n.peer_host ? ['Second nœud', n.peer_host] : null, n.peer_host ? ['Empreinte du second nœud', h('span', { class: 'fp' }, n.peer_fingerprint)] : null,
                n.ha.active_host ? ['Nœud actif', n.ha.active_host] : null,
                ['Adresse des données', n.data_host], ['Adresse de kastel vue par le nœud', n.kastel_address], ['Site', n.site], ['Contrôlé le', n.checked ? K.date(n.checked) : '—'], ['Ajouté le', K.date(n.created)]]),
              K.dsection(n.peer_host ? 'Jetons d\'API de kastel (un par nœud)' : 'Jeton d\'API de kastel', 'key-round', tokTable(n)),
              K.dsection('Fonctions', 'layers', n.functions.length ? [fnTable(n), h('div', { class: 'kst-fns' }, n.functions.map((fn) => fnRow(fn, n)))]
                : h('p', { class: 'muted' }, 'Aucune fonction : en ajouter une pour paramétrer le nœud.'))),
            actions: [K.can('admin') && n.admin_rights ? K.btn('Ajouter une fonction', () => addFunction(n), 'btn-primary', {}, 'plus') : null,
              K.can('operator') ? K.btn('Contrôler maintenant', () => check(n), '', {}, 'clipboard-check') : null,
              K.btn('Mise à jour…', () => maj(n), '', {}, 'circle-arrow-up'),
              h('a', { class: 'btn', href: n.url, target: '_blank', rel: 'noopener' }, K.icon('external-link'), 'Ouvrir kstore'),
              K.can('admin') ? K.btn('Modifier…', () => edit(n), '', {}, 'pencil') : null,
              K.can('admin') ? K.btn('Retirer…', () => retirerNoeud(n), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
    }
  };
})();
