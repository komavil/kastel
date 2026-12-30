/* kastel — module Reprise, continuité (0.6.3) : copie hors site faite par kastel (dépôt kastel distant, stockage objet
   S3, SFTP ; essai, copie, vérification, rapatriement), réplique PCA (cible du site B, cycle synchro / test / bascule /
   retour / confirmation, mandataires du site B par vCenter, sites de reprise : vCenter du site B, valeurs par défaut et
   correspondances A → B des réseaux, datastores, dossiers et pools) et changement d'adresse à la reprise (règles par réseau, journal,
   retour à l'adresse d'origine). Pages *Reprise › Copie hors site*, *Réplique PCA*, *Adresses à la reprise* et blocs
   du panneau « Reprise » d'une VM.
   API : /api/v1/reprise/offsite/…, /pca…, /reip/… (server/kastel/reprise_api.py). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const API = '/api/v1/reprise';
  const reauthVisible = () => K.me && (K.me.source === 'local' || K.me.source === 'ad');
  const reauthValue = (ra) => (K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim()) || null;
  const copier = async (txt) => {
    try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'warn'); }
  };
  const jour = (ts) => new Date(ts * 1000).toLocaleDateString(K.locale(), { timeZone: 'Europe/Paris' });
  const cleBox = (txt) => h('div', { class: 'kc-key' }, h('code', { class: 'mono wrap' }, txt), K.btn('Copier', () => copier(txt), 'btn-sm btn-ghost', {}, 'copy'));

  /* Empreinte SHA256 d'une clé publique SSH « type base64 » (format de ssh-keygen -l), calculée dans le navigateur. */
  async function empreinte(ligne) {
    try {
      const b = atob(String(ligne).trim().split(/\s+/)[1] || '');
      const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
      const d = new Uint8Array(await crypto.subtle.digest('SHA-256', u));
      return 'SHA256:' + btoa(String.fromCharCode(...d)).replace(/=+$/, '');
    } catch (_) { return null; }
  }

  /* Relevé des clés d'hôte d'un serveur SSH (POST /offsite/host-keys) : chaque clé avec son empreinte SHA256, à
     comparer à celle du serveur avant de l'épingler. Jamais d'acceptation automatique : la case de confirmation est
     exigée. Renvoie { el, value() } ; value() = ligne de clé choisie et confirmée, ou null. */
  function choixCleHote(getHost, getPort, actuelle) {
    const box = h('div', { class: 'kc-hostkeys' });
    const ok = K.check('J\'ai comparé cette empreinte à celle affichée sur le serveur (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub)', false);
    let choisie = actuelle || null, confirmee = !!actuelle;
    const etat = h('div');
    const dessinerActuelle = async () => {
      if (!actuelle) return;
      const fp = await empreinte(actuelle);
      K.add(K.clear(etat), h('div', { class: 'kc-pinned' }, K.icon('lock'), h('div', {}, h('b', {}, K.t('Clé épinglée')), ' ', h('span', { class: 'mono' }, actuelle.split(' ')[0]),
        h('div', { class: 'mono kc-fp' }, fp || '—'))));
    };
    const relever = async () => {
      const host = getHost();
      if (!host) { K.toast('Saisir d\'abord l\'adresse du serveur.', 'error'); return; }
      K.clear(box).append(K.loading('Relevé des clés d\'hôte…'));
      let keys;
      try { keys = await K.post(API + '/offsite/host-keys', { host, port: +getPort() || 22 }); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); return; }
      if (!keys.length) { K.clear(box).append(K.note('Aucune clé d\'hôte relevée : serveur injoignable depuis l\'appliance, ou port fermé.', 'warn')); return; }
      choisie = null; confirmee = false; ok.input.checked = false;
      K.add(K.clear(box),
        h('div', { class: 'field-label' }, K.t('Clés proposées par {h}', { h: host })),
        h('div', { class: 'pick kc-pick' }, keys.map((k, i) => h('label', {},
          h('input', { type: 'radio', name: 'kc-hk', value: k.key, checked: i === 0, onchange: () => { choisie = k.key; confirmee = false; ok.input.checked = false; } }),
          h('span', { class: 'mono' }, k.type), h('span', { class: 'mono kc-fp' }, k.fingerprint)))),
        ok.el);
      choisie = keys[0].key;
    };
    ok.input.addEventListener('change', () => { confirmee = ok.input.checked; });
    dessinerActuelle();
    return { el: h('div', { class: 'form' }, etat, h('div', { class: 'btn-row' }, K.btn(actuelle ? 'Relever à nouveau' : 'Relever les clés d\'hôte', relever, 'btn-sm', {}, 'fingerprint')), box),
      value: () => (choisie && confirmee ? choisie : null), changed: () => choisie !== actuelle };
  }

  async function clePublique(url, titre, texte) {
    const r = await K.get(url);
    K.modal(titre, h('div', { class: 'form' }, K.note(texte, 'info'), cleBox(r.public_key)), [{ label: 'Fermer', kind: 'btn-primary' }], { icon: 'key-round', tone: 'protect' });
  }

  /* ================================================================== copie hors site : destinations */
  const TYPE = { depot: ['Dépôt kastel distant', 'database'], s3: ['Stockage objet S3', 'boxes'], sftp: ['Serveur SFTP', 'terminal'] };
  /* Débit limité d'une destination : « 200 Mbit/s, 08:00-20:00 », « 200 Mbit/s, toute la journée » ou « sans limite ». */
  const debitTexte = (p) => (p && +p.debit_mbps ? K.t('{d} Mbit/s, {p}', { d: p.debit_mbps, p: p.plage || K.t('toute la journée') }) : K.t('sans limite'));
  const COPIE_ETAT = { 'en cours': ['info', 'activity'], 'copiée': ['ok', 'circle-check'], 'échec': ['danger', 'circle-x'], 'à refaire': ['warn', 'triangle-alert'], 'élaguée': ['off', 'circle-minus'] };
  const copiePill = (s) => { const [k, i] = COPIE_ETAT[s] || ['off']; return K.pill(K.t(s), k, i); };
  const ou = (t, repos) => {
    const p = t.params || {};
    if (t.kind === 's3') return (p.endpoint || '').replace(/^https:\/\//, '') + ' · ' + p.bucket + (p.prefix ? '/' + p.prefix : '');
    if (t.kind === 'sftp') return p.username + '@' + p.host + (p.port && p.port !== 22 ? ':' + p.port : '') + (p.path ? ' · ' + p.path : '');
    return ((repos || []).find((r) => r.id === p.repository_id) || {}).name || p.repository_id || '—';
  };
  /* Immuable : affiché seulement quand le serveur l'a établi (S3 : Object Lock relevé actif au dernier essai ;
     dépôt : coffre immuable kstore). */
  const immuPill = (t) => {
    if (t.immutable) return K.pill('immuable', 'ok', 'lock');
    if (t.kind === 'sftp') return K.pill('non immuable', 'off', 'circle-minus');
    if (t.kind === 's3' && t.params && t.params.lock_mode !== 'aucun') return K.pill(t.probe && t.probe.at ? 'Object Lock non relevé' : 'immuabilité non vérifiée', 'warn', 'triangle-alert');
    return K.pill('non immuable', 'off', 'circle-minus');
  };
  const essaiPill = (t) => !t.probe || !t.probe.at ? K.pill('jamais essayée', 'off', 'clock') : t.probe.ok ? K.pill('essai réussi', 'ok') : K.pill('essai en échec', 'danger');

  async function editDestination(t, repos) {
    const p = (t && t.params) || {};
    let kind = t ? t.kind : 's3';
    const name = K.input({ value: t ? t.name : '', maxlength: 63 });
    const zone = h('div', { class: 'form' });
    const f = {
      repository_id: K.select(repos.map((r) => [r.id, r.name + (r.kstore ? ' · ' + K.t(r.kstore.label) : '')]), p.repository_id || (repos[0] || {}).id),
      endpoint: K.input({ value: p.endpoint || '', maxlength: 300, spellcheck: 'false' }),
      bucket: K.input({ value: p.bucket || '', maxlength: 63, spellcheck: 'false' }),
      region: K.input({ value: p.region || 'us-east-1', maxlength: 32 }),
      prefix: K.input({ value: p.prefix === undefined ? 'kastel' : p.prefix, maxlength: 200 }),
      access_key: K.input({ value: p.access_key || '', maxlength: 128, autocomplete: 'off', spellcheck: 'false' }),
      secret_key: K.input({ type: 'password', maxlength: 256, autocomplete: 'new-password', }),
      addressing: K.select([['path', K.t('par chemin (https://hôte/seau)')], ['virtual', K.t('par hôte (https://seau.hôte)')]], p.addressing || 'path'),
      lock_mode: K.select([['COMPLIANCE', K.t('COMPLIANCE : personne ne raccourcit le verrou')], ['GOVERNANCE', K.t('GOVERNANCE : un compte autorisé peut le lever')], ['aucun', K.t('aucun verrou')]], p.lock_mode || 'COMPLIANCE'),
      ca_pem: h('textarea', { class: 'input mono', rows: 4, maxlength: 20000, 'aria-label': 'Autorité de certification' }),
      host: K.input({ value: p.host || '', maxlength: 253, spellcheck: 'false' }),
      port: K.input({ type: 'number', min: 1, max: 65535, value: p.port || 22, class: 'input input-num' }),
      username: K.input({ value: p.username || '', maxlength: 32, spellcheck: 'false' }),
      path: K.input({ value: p.path || '', maxlength: 200, spellcheck: 'false' }),
      auth: K.select([['key', K.t('clé SSH de kastel')], ['password', K.t('mot de passe')]], p.auth || 'key'),
      password: K.input({ type: 'password', maxlength: 256, autocomplete: 'new-password', }),
      verify_every_days: K.input({ type: 'number', min: 0, max: 90, value: p.verify_every_days === undefined ? 7 : p.verify_every_days }),
      sample_percent: K.input({ type: 'number', min: 1, max: 100, value: p.sample_percent || 5 }),
      debit_mbps: K.input({ type: 'number', min: 0, max: 100000, value: p.debit_mbps || 0 }),
      plage: K.input({ value: p.plage || '', maxlength: 11, spellcheck: 'false', autocomplete: 'off', pattern: '[0-2][0-9]:[0-5][0-9]-[0-2][0-9]:[0-5][0-9]' }),
    };
    const hk = choixCleHote(() => f.host.value.trim(), () => f.port.value, p.host_key || null);
    const ra = K.reauthField();
    const figes = t && (t.copies || t.objects);   // préfixe et dossier figés dès qu'une copie existe
    if (figes) { f.prefix.disabled = true; f.path.disabled = true; }
    // champs dont le changement exige de ressaisir le secret de la destination
    const SENSIBLES = { s3: ['endpoint', 'bucket', 'region', 'addressing', 'access_key'], sftp: ['host', 'port', 'username', 'auth'] };
    const initial = {}; for (const k of [...SENSIBLES.s3, ...SENSIBLES.sftp]) initial[k] = f[k].value;
    const cleKastel = h('div');
    const dessinerAuth = async () => {
      K.clear(cleKastel);
      f.password.closest('.field').hidden = f.auth.value !== 'password';
      if (f.auth.value === 'key') {
        try { const r = await K.get(API + '/offsite/ssh-key'); cleKastel.append(K.field('Clé publique de kastel (à ajouter au fichier authorized_keys du compte)', cleBox(r.public_key))); } catch (e) { cleKastel.append(K.note(e.detail || e.message, 'warn')); }
      }
    };
    const pw = K.field('Mot de passe', f.password, t && t.secret_set ? 'Vide : mot de passe enregistré gardé.' : null);
    const dessiner = () => {
      K.clear(zone);
      if (kind === 'depot') {
        zone.append(repos.length ? K.field('Dépôt de destination', f.repository_id, 'Dépôt kastel rattaché sur un autre site (nœud kstore). Immuable s\'il est porté par un coffre immuable kstore.')
          : K.note('Aucun dépôt rattaché : rattacher d\'abord le dépôt distant (Infrastructure, Dépôts).', 'warn'));
      } else if (kind === 's3') {
        zone.append(h('div', { class: 'form-grid' }, K.field('Point d\'accès', f.endpoint, 'HTTPS obligatoire, par exemple https://s3.example.org.'), K.field('Seau', f.bucket, 'Créé avec Object Lock pour une copie immuable.')),
          h('div', { class: 'form-grid' }, K.field('Région', f.region), K.field('Préfixe', f.prefix, figes ? 'Non modifiable : des copies existent.' : null), K.field('Adressage', f.addressing)),
          h('div', { class: 'form-grid' }, K.field('Clé d\'accès', f.access_key), K.field('Clé secrète', f.secret_key, t && t.secret_set ? 'Vide : clé enregistrée gardée.' : null)),
          K.field('Verrouillage des objets (Object Lock)', f.lock_mode, 'La destination n\'est dite immuable qu\'après un essai qui relève Object Lock actif sur le seau.'),
          K.advanced('Autorité de certification propre', K.field('Certificat PEM (-----BEGIN CERTIFICATE-----…)', f.ca_pem, p.ca_pem_set ? 'Vide : certificat enregistré gardé.' : 'Vide : autorités publiques du système.')));
      } else {
        zone.append(h('div', { class: 'form-grid' }, K.field('Serveur', f.host), K.field('Port', f.port), K.field('Compte', f.username)),
          K.field('Dossier', f.path, figes ? 'Non modifiable : des copies existent.' : 'Relatif au dossier du compte. Vide : dossier du compte.'),
          h('div', { class: 'form-grid' }, K.field('Authentification', f.auth), pw), cleKastel,
          h('div', { class: 'label-upper' }, 'Clé d\'hôte du serveur'),
          K.note('La clé d\'hôte est épinglée : kastel refuse tout serveur qui en présente une autre. Comparer l\'empreinte SHA256 relevée à celle du serveur avant de confirmer.', 'info'),
          hk.el, K.note('Une destination SFTP n\'est jamais immuable : la note de conformité le signale.', 'warn'));
        dessinerAuth();
      }
      zone.append(h('div', { class: 'label-upper' }, 'Vérification d\'intégrité'),
        h('div', { class: 'form-grid' }, K.field('Tous les (jours)', f.verify_every_days, '0 : jamais planifiée (Vérifier reste possible).'), K.field('Blocs relus (%)', f.sample_percent, 'Index et manifestes : toujours relus en entier.')),
        h('div', { class: 'label-upper' }, 'Débit'),
        h('div', { class: 'form-grid' }, K.field('Débit limité (Mbit/s)', f.debit_mbps, '0 : sans limite. Ménage le lien entre les sites.'),
          K.field('Plage horaire de la limite', f.plage, 'HH:MM-HH:MM, heure de l\'appliance (ex. 08:00-20:00, ou 22:00-06:00 à cheval sur minuit). Vide : toute la journée.')));
    };
    f.auth.addEventListener('change', dessinerAuth);
    const types = t ? null : K.choices(Object.entries(TYPE).map(([k, [ti, ic]]) => ({ value: k, icon: ic, title: K.t(ti), tone: 'protect',
      text: K.t(k === 's3' ? 'immuable par Object Lock' : k === 'depot' ? 'nœud kstore d\'un autre site' : 'jamais immuable') })), kind, (x) => { kind = x; dessiner(); });
    dessiner();
    K.modal(t ? K.t('Destination {n}', { n: t.name }) : 'Nouvelle destination hors site', h('div', { class: 'form' },
      K.field('Nom', name), types ? h('div', { class: 'label-upper' }, 'Type') : null, types,
      t ? h('div', { class: 'btn-row' }, K.tile(TYPE[kind][1], 'protect'), h('b', {}, K.t(TYPE[kind][0]))) : null, zone,
      t && kind !== 'depot' ? K.note(kind === 's3' ? 'Changer le point d\'accès, le seau, la région, l\'adressage ou la clé d\'accès exige de ressaisir la clé secrète.'
        : 'Changer le serveur, le port, le compte, l\'authentification ou la clé d\'hôte exige de ressaisir le secret de la destination.', 'info') : null,
      reauthVisible() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: t ? 'Enregistrer' : 'Créer', kind: 'btn-primary', icon: 'save', action: async () => {
        const b = { name: name.value.trim(), kind, verify_every_days: +f.verify_every_days.value, sample_percent: +f.sample_percent.value,
          debit_mbps: +f.debit_mbps.value || 0, plage: f.plage.value.trim() };
        if (kind === 'depot') b.repository_id = f.repository_id.value;
        else if (kind === 's3') {
          Object.assign(b, { endpoint: f.endpoint.value.trim(), bucket: f.bucket.value.trim(), region: f.region.value.trim(), prefix: f.prefix.value.trim(),
            access_key: f.access_key.value.trim(), addressing: f.addressing.value, lock_mode: f.lock_mode.value });
          if (f.secret_key.value) b.secret_key = f.secret_key.value;
          if (f.ca_pem.value.trim()) b.ca_pem = f.ca_pem.value.trim();
        } else {
          const cle = hk.value();
          if (!cle) { K.toast(hk.changed() ? 'Confirmer l\'empreinte de la clé d\'hôte choisie.' : 'Relever la clé d\'hôte du serveur, puis confirmer son empreinte.', 'error'); return true; }
          Object.assign(b, { host: f.host.value.trim(), port: +f.port.value || 22, username: f.username.value.trim(), path: f.path.value.trim(), auth: f.auth.value, host_key: cle });
          const mdp = f.password.value;
          if (mdp) b.password = mdp;
        }
        if (t && SENSIBLES[kind]) {
          const change = SENSIBLES[kind].some((k) => f[k].value !== initial[k]) || (kind === 'sftp' && hk.changed());
          const secret = kind === 's3' ? f.secret_key.value : f.password.value;
          if (change && !secret && (kind === 's3' || f.auth.value === 'password')) { K.toast(kind === 's3' ? 'Ressaisir la clé secrète : un paramètre de connexion a changé.' : 'Ressaisir le mot de passe : un paramètre de connexion a changé.', 'error'); return true; }
        }
        if (figes) { delete b.prefix; delete b.path; }
        b.totp = reauthValue(ra);
        if (t) await K.put(API + '/offsite/targets/' + enc(t.id), b); else await K.post(API + '/offsite/targets', b);
        K.toast(t ? 'Destination enregistrée.' : 'Destination créée : lancer un essai.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'earth', tone: 'protect' });
  }

  async function essayer(t) {
    const r = await K.post(API + '/offsite/targets/' + enc(t.id) + '/probe');
    if (!r.ok) K.toast(K.t('Essai en échec : {e}', { e: K.t(r.error || '') }), 'error', 9000);
    else K.toast(t.kind === 's3' ? (r.object_lock ? 'Essai réussi : écriture possible, Object Lock actif sur le seau (copie immuable).' : 'Essai réussi : écriture possible, mais Object Lock n\'est pas actif sur ce seau (copie non immuable).')
      : 'Essai réussi : destination joignable, écriture possible.', r.object_lock || t.kind !== 's3' ? 'ok' : 'warn', 9000);
    K.refresh();
  }

  function verifier(t) {
    const full = K.check('Vérification complète (relit tous les blocs : long, et facturé en lecture sur un stockage objet)', false);
    K.modal(K.t('Vérifier {n}', { n: t.name }), h('div', { class: 'form' },
      K.note(K.t('Relit les fichiers copiés et compare leur empreinte SHA-256 à celle relevée à l\'envoi : tous les index et manifestes, et {p} % des blocs (au moins 50). Un écart passe la copie « à refaire » et lève une alerte.', { p: (t.params || {}).sample_percent || 5 }), 'info'), full.el), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Vérifier', kind: 'btn-primary', icon: 'badge-check', action: async () => {
        const r = await K.post(API + '/offsite/targets/' + enc(t.id) + '/verify', { full: full.input.checked });
        K.watchSession(r.session, K.t('Vérification : {n}', { n: t.name }), { icon: 'badge-check', onDone: () => K.refresh() });
      } }], { icon: 'badge-check', tone: 'protect' });
  }

  async function copierMaintenant(t) {
    const r = await K.post(API + '/offsite/targets/' + enc(t.id) + '/copy', {});
    K.watchSession(r.session, K.t('Copie hors site : {n}', { n: t.name }), { icon: 'earth', onDone: () => K.refresh() });
  }

  /* Copies hors site d'une VM (GET /offsite/copies?vm=) : tableau, avec Rapatrier (administrateur). */
  K.offsiteCopies = function (uuid, opts = {}) {
    const box = h('div', {}, K.loading());
    (async () => {
      let rows, repos = [];
      try { [rows, repos] = await Promise.all([K.get(API + '/offsite/copies?vm=' + enc(uuid)), K.can('admin') ? K.get('/api/v1/repositories') : []]); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); return; }
      const cols = [{ label: 'Destination', render: (c) => h('span', { class: 'kc-inl' }, K.icon((TYPE[c.target_kind] || ['', 'earth'])[1], 'ico-sm'), c.target_name) },
        { label: 'Point du', render: (c) => h('span', { class: 'kc-inl' }, K.date(c.started)) }, { label: 'État', render: (c) => copiePill(c.state) }];
      if (!opts.compact) cols.push({ label: 'Taille', render: (c) => c.bytes ? h('span', { class: 'kc-inl' }, K.bytes(c.bytes)) : '—' }, { label: 'Gardée jusqu\'au', render: (c) => c.keep_until ? jour(c.keep_until) : '—' },
        { label: 'Verrou jusqu\'au', render: (c) => c.lock_until ? h('span', { class: 'kc-inl' }, K.icon('lock', 'ico-sm'), jour(c.lock_until)) : '—' });
      cols.push({ label: 'Vérification', render: (c) => c.verified_at ? K.pill(K.ago(c.verified_at), c.verify_ok ? 'ok' : 'danger', c.verify_ok ? 'badge-check' : 'circle-x') : K.pill('non vérifiée', 'off', false) });
      if (K.can('admin')) cols.push({ label: '', cls: 'num', render: (c) => c.state === 'copiée' || c.state === 'à refaire' ? K.btn('Rapatrier…', () => rapatrier(c, repos), 'btn-sm', {}, 'cloud-download') : null });
      K.clear(box).append(K.table(cols, rows, { compact: true, empty: 'Aucune copie hors site pour cette VM.' }));
    })();
    return box;
  };

  function rapatrier(c, repos) {
    const rep = K.select(repos.map((r) => [r.id, r.name]), c.repository_id);
    const ra = K.reauthField();
    K.modal(K.t('Rapatrier la copie de {v}', { v: c.vm_name }), h('div', { class: 'form' },
      K.note(K.t('La copie du point du {d} (destination {t}) est ramenée dans un dépôt local : chaque fichier est contrôlé par son empreinte avant d\'entrer dans le dépôt, le manifeste en dernier. Le point est ensuite restaurable comme tout point du dépôt.', { d: K.date(c.started), t: c.target_name }), 'info'),
      K.field('Dépôt local', rep, 'Même identité que le dépôt d\'origine : le dépôt d\'origine réparé, ou son miroir rattaché. Un autre dépôt est refusé.'),
      reauthVisible() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Rapatrier', kind: 'btn-primary', icon: 'cloud-download', action: async () => {
        const r = await K.post(API + '/offsite/copies/' + enc(c.id) + '/repatriate', { repository_id: rep.value, totp: reauthValue(ra) });
        K.watchSession(r.session, K.t('Rapatriement : {v}', { v: c.vm_name }), { icon: 'cloud-download' });
      } }], { icon: 'cloud-download', tone: 'protect' });
  }

  async function copiesDuneVm() {
    const vms = (await K.get('/api/v1/vms')).sort((a, b) => a.name.localeCompare(b.name));
    const sel = K.select(vms.map((v) => [v.uuid, v.name]), (vms[0] || {}).uuid, { 'aria-label': 'VM' });
    const zone = h('div');
    const draw = () => K.clear(zone).append(sel.value ? K.offsiteCopies(sel.value) : h('p', { class: 'muted' }, 'Aucune VM.'));
    sel.addEventListener('change', draw);
    K.modal('Copies hors site d\'une VM', h('div', { class: 'form' }, K.field('VM', sel), zone), [{ label: 'Fermer', kind: 'btn-primary' }], { wide: true, icon: 'earth', tone: 'protect' });
    draw();
  }

  K.pages.horssite = {
    title: 'Copie hors site',
    async render(el) {
      if (!K.can('operator')) {
        el.append(K.pageHead(null, 'kastel copie lui-même chaque point vers une seconde destination, choisie par niveau de service.'));
        el.append(K.tabs(K.REPRISE_TABS, 'horssite'));
        el.append(K.empty('lock', 'Réservé aux opérateurs', 'Les destinations hors site (adresses, comptes) ne sont visibles qu\'à partir du rôle opérateur. Les copies d\'une VM restent visibles dans son panneau Reprise.'));
        return;
      }
      const [lst, repos, lv] = await Promise.all([K.get(API + '/offsite/targets'), K.get('/api/v1/repositories'), K.get(API + '/levels')]);
      const parNiveau = (t) => lv.filter((l) => l.offsite_target_id === t.id);
      el.append(K.pageHead(null, 'kastel copie lui-même chaque point vers une seconde destination, choisie par niveau de service. Les fichiers partent tels qu\'ils sont dans le dépôt, déjà chiffrés : la destination ne voit jamais une donnée en clair.',
        [K.can('admin') ? K.btn('Nouvelle destination…', () => editDestination(null, repos), 'btn-primary', {}, 'plus') : null,
          K.btn('Copies d\'une VM…', copiesDuneVm, '', {}, 'history'),
          K.can('admin') ? K.btn('Clé publique SFTP', () => clePublique(API + '/offsite/ssh-key', 'Clé publique SFTP de kastel', 'À ajouter au fichier authorized_keys du compte de chaque destination SFTP authentifiée par clé.'), '', {}, 'key-round') : null],
        { stats: [[null, String(lst.length), 'destinations'], [null, String(lst.filter((t) => t.immutable).length), 'immuables'], [null, String(lst.reduce((a, t) => a + t.copies, 0)), 'copies'], [null, K.bytes(lst.reduce((a, t) => a + (t.stored || 0), 0)), 'stockés']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'horssite'));
      const sansDest = lv.filter((l) => l.offsite_every_days && !l.offsite_target_id && !l.offsite_repository_id);
      if (sansDest.length) el.append(K.note(K.t('Niveaux avec une copie hors site prévue mais sans destination : {l}. Choisir la destination dans Niveaux de service.', { l: sansDest.map((l) => l.label).join(', ') }), 'warn'));
      K.master(el, {
        search: true,
        filters: [{ key: 'immu', label: 'Immuables', icon: 'lock', test: (t) => t.immutable }, { key: 'ko', label: 'Essai en échec', icon: 'circle-x', test: (t) => t.probe && t.probe.at && !t.probe.ok }],
        groups: [{ key: 't', title: 'Destinations', icon: 'earth', items: lst, id: (t) => t.id, cols: 3,
          empty: K.empty('earth', 'Aucune destination hors site', 'Ajouter un dépôt kastel distant, un seau S3 ou un serveur SFTP, puis le choisir dans un niveau de service.', K.can('admin') ? [K.btn('Nouvelle destination…', () => editDestination(null, repos), 'btn-primary', {}, 'plus')] : null, true),
          row: (t) => ({ icon: TYPE[t.kind][1], tone: 'protect', name: t.name, sub: document.createTextNode(K.t(TYPE[t.kind][0]) + ' · ' + ou(t, repos)),
            cols: [['Copies', String(t.copies)], ['Stockés', K.bytes(t.stored)], ['Dernière copie', t.last_copy ? K.ago(t.last_copy) : '—']],
            end: [immuPill(t), essaiPill(t), t.params && +t.params.debit_mbps ? h('span', { title: debitTexte(t.params) }, K.pill(K.t('≤ {d} Mbit/s', { d: t.params.debit_mbps }), 'info', 'gauge')) : null].filter(Boolean) }) }],
        detail(t) {
          const p = t.params || {}, pr = t.probe || {};
          const niv = parNiveau(t);
          return { icon: TYPE[t.kind][1], tone: 'protect', title: t.name, sub: K.t(TYPE[t.kind][0]), status: [immuPill(t), essaiPill(t)],
            body: h('div', {},
              K.summary([['Emplacement', h('span', { class: 'mono wrap' }, document.createTextNode(ou(t, repos)))],
                t.kind === 's3' ? ['Verrouillage', p.lock_mode === 'aucun' ? K.t('aucun') : p.lock_mode + ' · ' + K.t(pr.at ? (pr.object_lock ? 'Object Lock actif sur le seau' : 'Object Lock absent du seau') : 'non vérifié')] : null,
                t.kind === 's3' ? ['Région · adressage', p.region + ' · ' + K.t(p.addressing === 'virtual' ? 'par hôte' : 'par chemin')] : null,
                t.kind === 'sftp' ? ['Authentification', K.t(p.auth === 'password' ? 'mot de passe' : 'clé SSH de kastel')] : null,
                t.kind === 'sftp' ? ['Clé d\'hôte épinglée', h('span', { class: 'mono' }, (p.host_key || '').split(' ')[0] || '—')] : null,
                ['Niveaux qui l\'utilisent', niv.length ? h('span', { class: 'btn-row' }, niv.map((l) => K.niveauPill(l.level))) : K.t('aucun')],
                ['Copies réussies', String(t.copies) + (t.bytes ? ' · ' + K.bytes(t.bytes) : '')], ['Fichiers stockés', K.t('{n} fichiers · {b}', { n: t.objects, b: K.bytes(t.stored) })],
                ['Dernière copie', t.last_copy ? K.date(t.last_copy) : K.t('aucune')],
                ['Débit limité', debitTexte(p)],
                ['Vérification', p.verify_every_days ? K.t('tous les {d} jours, {p} % des blocs', { d: p.verify_every_days, p: p.sample_percent }) : K.t('non planifiée')]]),
              t.copies || t.objects ? h('p', { class: 'muted' }, K.t('Des copies existent sur cette destination : elle ne peut pas être supprimée, et son préfixe ou son dossier ne change plus.')) : null,
              K.dsection('Dernier essai', 'activity', pr.at ? h('div', {}, K.summary([['Le', K.date(pr.at)], ['Résultat', pr.ok ? K.pill('réussi', 'ok') : K.pill('échec', 'danger')], ['Durée', pr.ms !== undefined ? pr.ms + ' ms' : '—']]),
                pr.error ? K.note(K.t(pr.error), 'danger') : null) : h('p', { class: 'muted' }, K.t('Jamais essayée : Essayer vérifie l\'accès, l\'écriture et (S3) Object Lock.')))),
            actions: [K.can('operator') ? K.btn('Essayer', () => essayer(t), 'btn-primary', {}, 'zap') : null,
              K.can('operator') ? K.btn('Copier maintenant', () => copierMaintenant(t), '', {}, 'upload') : null,
              K.can('operator') ? K.btn('Vérifier…', () => verifier(t), '', {}, 'badge-check') : null,
              K.can('admin') ? K.btn('Modifier', () => editDestination(t, repos), '', {}, 'pencil') : null,
              K.can('admin') ? K.btn('Supprimer', () => K.confirmDanger('Supprimer la destination', K.t('La destination {n} est retirée de kastel. Elle ne porte aucune copie.', { n: t.name }), t.name, async (_, totp) => {
                await K.api('DELETE', API + '/offsite/targets/' + enc(t.id), { totp: totp || null }); K.toast('Destination supprimée.', 'ok'); K.refresh();
              }), 'btn-danger', t.copies || t.objects ? { disabled: true, title: K.t('Des copies existent sur cette destination : suppression refusée.') } : {}, 'trash-2') : null] };
        },
      });
      K.autoRefresh(30000);
    }
  };

  /* ================================================================== réplique PCA */
  // états de l'automate (server/kastel/_vendor/repli/cycle.py) et opérations permises dans chacun
  const ETATS = {
    inventoriee: ['Inventoriée', 'off', 'circle-dot', 'Cible définie ; la réplique est créée à la première synchronisation (amorçage depuis le dernier point).'],
    synchro: ['Synchronisée', 'ok', 'refresh-cw', 'Source en production ; réplique éteinte et verrouillée, tenue à jour à chaque passe.'],
    test: ['En test', 'info', 'badge-check', 'Réplique démarrée sur le réseau de test isolé ; la source reste en production.'],
    basculee: ['Basculée', 'warn', 'route', 'La réplique est en production ; la source est éteinte et verrouillée.'],
    retour: ['Retour en cours', 'warn', 'undo-2', 'Réplication inverse vers la source éteinte ; confirmer le retour pour redémarrer la source.'],
    migree: ['Bascule confirmée', 'ok', 'circle-check', 'La réplique est devenue la production ; la source reste verrouillée.'],
  };
  const PERMIS = { sync: ['inventoriee', 'synchro', 'retour', 'basculee'], test: ['synchro'], 'test-cancel': ['test'],
    cutover: ['synchro', 'retour'], rollback: ['basculee'], 'confirm-return': ['retour'], confirm: ['basculee'] };
  const permis = (op, st) => (PERMIS[op] || []).includes(st);
  const etatPill = (st) => { const e = ETATS[st] || [st, 'off']; return K.pill(K.t(e[0]), e[1], e[2]); };
  const fraicheur = (r) => r.last_error && r.last_sync_ok === false ? K.pill('passe en échec', 'danger')
    : r.up_to_date ? K.pill(K.t('à jour ({a})', { a: K.span(r.age_s) }), 'ok', 'clock') : r.state === 'migree' ? null
      : r.age_s !== null && r.age_s !== undefined ? K.pill(K.t('en retard ({a})', { a: K.span(r.age_s) }), 'warn', 'clock') : K.pill('jamais synchronisée', 'off', 'clock');

  // opération → [libellé, état d'arrivée (null : inchangé), rôle requis]
  const SUITE = { sync: ['Synchroniser', null, 'opérateur'], test: ['Tester', 'test', 'opérateur'], 'test-cancel': ['Terminer le test', 'synchro', 'opérateur'],
    cutover: ['Basculer', 'basculee', 'administrateur'], rollback: ['Retour arrière', 'retour', 'administrateur'],
    'confirm-return': ['Confirmer le retour', 'synchro', 'administrateur'], confirm: ['Confirmer la bascule', 'migree', 'administrateur'] };
  /* Cycle d'une réplique : les six états en frise (l'état courant marqué par un cadre, une icône pleine et le texte
     « état actuel », pas seulement la couleur), puis les suites possibles depuis cet état. */
  function cycle(st) {
    const ordre = ['inventoriee', 'synchro', 'test', 'basculee', 'retour', 'migree'];
    const suites = Object.keys(SUITE).filter((op) => permis(op, st));
    return h('div', { class: 'kc-cycle', role: 'group', 'aria-label': K.t('Cycle de la réplique') },
      h('ol', { class: 'kc-frise' }, ordre.map((k) => h('li', { class: 'kc-st' + (k === st ? ' on' : ''), 'aria-current': k === st ? 'step' : null },
        K.icon(k === st ? 'circle-dot' : ETATS[k][2]), h('span', {}, K.t(ETATS[k][0])), k === st ? h('b', { class: 'kc-ici' }, K.t('état actuel')) : null))),
      h('div', { class: 'label-upper' }, 'Suites possibles'),
      suites.length ? h('ul', { class: 'kc-suites' }, suites.map((op) => {
        const [lib, vers, role] = SUITE[op];
        const arr = op === 'sync' && st === 'inventoriee' ? 'synchro' : vers;
        return h('li', {}, h('b', {}, K.t(lib)), K.icon('arrow-right', 'ico-sm'), arr ? etatPill(arr) : h('span', { class: 'muted' }, K.t('état inchangé')), h('span', { class: 'muted' }, K.t(role)));
      })) : h('p', { class: 'muted' }, K.t('Aucune : cycle terminé.')));
  }

  // opérations qui touchent la production : ce qui va se passer, dit avant la confirmation
  const CRITIQUE = {
    cutover: ['Basculer {v} sur le site B', 'Basculer', 'route', [
      'arrêt propre de la VM source (production interrompue jusqu\'au démarrage de la réplique) ;',
      'passe finale : les dernières écritures de la source sont copiées sur la réplique ;',
      'source verrouillée dans vCenter (démarrage refusé) ;',
      'démarrage de la réplique {r} sur le site B, puis changement de ses adresses selon les règles par réseau.']],
    rollback: ['Retour arrière de {v}', 'Retour arrière', 'undo-2', [
      'réplication inverse : la réplique (en production) est copiée vers la source éteinte, la première passe est complète ;',
      'arrêt de la réplique, puis passe finale ;',
      'la source reste éteinte : « Confirmer le retour » la redémarre ensuite.']],
    'confirm-return': ['Confirmer le retour de {v}', 'Confirmer le retour', 'circle-check', [
      'démarrage de la VM source sur le site d\'origine, adresses d\'origine rétablies ;',
      'réplique éteinte et verrouillée ; la passe directe suivante est complète (suivi des blocs remis à zéro) ;',
      'la sauvegarde suivante de la source est complète.']],
    confirm: ['Confirmer la bascule de {v}', 'Confirmer la bascule', 'circle-check', [
      'la réplique {r} devient la production, définitivement ;',
      'la source reste verrouillée dans vCenter ; le cycle de la réplique est terminé ;',
      'pour protéger la nouvelle production, lui attribuer un niveau de service.']],
  };

  function opCritique(r, op, after) {
    const [titre, bouton, ic, etapes] = CRITIQUE[op];
    const inp = K.input({ autocomplete: 'off', spellcheck: 'false' });
    const ra = K.reauthField();
    const v = { v: r.vm_name, r: r.replica_name || K.t('(réplique)') };
    const sansVerrou = op === 'cutover' || op === 'rollback' ? K.check('Sans verrou de démarrage (dérogation)', false) : null;
    K.modal(K.t(titre, v), h('div', { class: 'form' },
      K.note(h('div', {}, h('strong', {}, K.t('Ce qui va se passer :')), h('ol', { class: 'kc-steps' }, etapes.map((s) => h('li', {}, K.t(s, v)))),
        h('div', {}, K.t('Jamais les deux VM allumées sur leur réseau de production en même temps.'))), 'danger'),
      sansVerrou ? h('div', { class: 'kc-derog' }, sansVerrou.el, h('p', {}, h('strong', {}, K.t('À cocher seulement si le compte vCenter de kastel n\'a pas le privilège Global.Disable : la VM arrêtée n\'est alors pas verrouillée dans vCenter, et rien n\'empêche plus de la redémarrer à la main pendant que l\'autre tourne. Deux VM identiques sur le même réseau : conflits d\'adresse et données divergentes.')))) : null,
      K.field(h('span', {}, K.t('Saisir le nom de la VM'), ' ', h('code', {}, r.vm_name), ' ', K.t('pour confirmer')), inp),
      reauthVisible() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: bouton, kind: 'btn-danger-fill', icon: ic, action: async () => {
        if (inp.value !== r.vm_name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
        const s = await K.post(API + '/pca/' + enc(r.vm_uuid) + '/' + op, Object.assign({ confirm: inp.value, totp: reauthValue(ra) }, sansVerrou && sansVerrou.input.checked ? { without_lock: true } : {}));
        K.watchSession(s.session, K.t(titre, v), { icon: ic, onDone: after });
      } }], { icon: 'triangle-alert', tone: 'danger' });
  }

  async function opSimple(r, op, after) {
    const run = async () => {
      const s = await K.post(API + '/pca/' + enc(r.vm_uuid) + '/' + op, {});
      K.watchSession(s.session, K.t(op === 'sync' ? 'Synchronisation : {v}' : op === 'test' ? 'Test de la réplique : {v}' : 'Fin du test : {v}', { v: r.vm_name }), { icon: op === 'sync' ? 'refresh-cw' : 'badge-check', onDone: after });
    };
    if (op !== 'test') return run();
    const tn = (r.target || {}).test_network;
    K.modal(K.t('Tester la réplique de {v}', { v: r.vm_name }), h('div', { class: 'form' },
      K.note(h('div', {}, K.t('Un instantané de la réplique est pris, ses cartes passent sur le réseau de test isolé, puis elle démarre. La source reste en production, sans interruption.'),
        h('div', {}, h('b', {}, tn ? K.t('Réseau de test : {n}', { n: tn }) : K.t('Aucun réseau de test défini : le test est refusé.'))),
        h('div', {}, K.t('« Terminer le test » éteint la réplique, revient à l\'instantané et remet ses cartes.'))), tn ? 'info' : 'warn')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Tester', kind: 'btn-primary', icon: 'badge-check', action: run }], { icon: 'badge-check', tone: 'protect' });
  }

  /* Cible de la réplique d'une VM (PUT /pca/{uuid}) : hôte, datastore et réseaux du site B relevés dans vCenter. */
  K.pcaTarget = async function (vm, after) {
    const cur = vm.target || {};
    const [hosts, proxy, sites, vcs] = await Promise.all([vm.vcenter_id ? K.get('/api/v1/vcenters/' + enc(vm.vcenter_id) + '/hosts').catch(() => null) : null, K.get(API + '/pca-proxy').catch(() => null),
      K.get(API + '/pca-sites').catch(() => []), K.get('/api/v1/vcenters').catch(() => [])]);
    // sites de reprise qui partent du vCenter de la VM : la cible est résolue par leurs correspondances
    const mesSites = sites.filter((x) => x.source_vcenter_id === vm.vcenter_id);
    let quoi = cur.site_id && mesSites.some((x) => x.id === cur.site_id) ? 'site' : cur.host || !mesSites.length ? 'manuel' : 'site';
    const siteSel = K.select(mesSites.map((x) => [x.id, x.name]), cur.site_id || (mesSites[0] || {}).id);
    const siteInfo = h('div');
    const siteMode = h('div');
    let siteModeVal = vm.mode || 'mandataire', siteProxy = null;
    const dessinerSite = async () => {
      const x = mesSites.find((y) => y.id === siteSel.value);
      if (!x) { K.clear(siteInfo); K.clear(siteMode); return; }
      const autre = x.target_vcenter_id !== vm.vcenter_id;
      siteProxy = await mandatairePour(x.target_vcenter_id, !autre);
      const nb = Object.values(x.maps || {}).reduce((a, m) => a + Object.keys(m || {}).length, 0);
      K.clear(siteInfo).append(K.summary([['vCenter du site B', h('span', { class: 'btn-row' }, vcNom(vcs, x.target_vcenter_id), autre ? K.pill('autre vCenter', 'info', 'git-compare-arrows') : null)],
        ['Par défaut', [x.host, x.datastore].join(' · ')], ['Réseau par défaut', x.network || K.t('aucun (correspondance exigée)')],
        ['Réseau de test', x.test_network || K.pill('aucun : test refusé', 'warn')], ['Correspondances', K.plural(nb, 'correspondance')], ['Suffixe', x.suffix || '-pca']]));
      if (autre) siteModeVal = 'mandataire';
      const ch = K.choices([{ value: 'local', icon: 'hard-drive', title: K.t('Local'), text: K.t(autre ? 'impossible : l\'appliance ne voit pas les datastores de l\'autre vCenter' : 'l\'appliance voit les datastores des deux VM'), tone: 'protect', disabled: autre },
        { value: 'mandataire', icon: 'server-cog', title: K.t('Mandataire du site B'), text: K.t(siteProxy ? 'VM Linux du site B qui écrit les disques' : 'mandataire non configuré pour ce vCenter'), tone: 'protect', disabled: !siteProxy }],
      siteProxy || autre ? siteModeVal : 'local', (v) => { siteModeVal = v; });
      siteModeVal = ch.val();
      K.add(K.clear(siteMode), h('div', { class: 'label-upper' }, 'Mode de copie'), ch,
        autre && !siteProxy ? K.note('Réplique dans un autre vCenter : déclarer d\'abord le mandataire du site B pour ce vCenter (Réplique PCA, Mandataires du site B).', 'warn') : null);
    };
    siteSel.addEventListener('change', dessinerSite);
    const opt = (lst, v, vide) => (vide ? [['', K.t(vide)]] : []).concat(lst.map((x) => [x, x])).concat(v && !lst.includes(v) ? [[v, v]] : []);
    const host = hosts ? K.select(opt(hosts.map((x) => x.name), cur.host), cur.host || (hosts[0] || {}).name) : K.input({ value: cur.host || '', maxlength: 200 });
    const ds = h('select', { class: 'input' }), net = h('select', { class: 'input' }), tnet = h('select', { class: 'input' });
    const remplir = () => {
      const hh = (hosts || []).find((x) => x.name === host.value) || { datastores: [], networks: [] };
      const sel = (s, lst, v, vide) => { K.clear(s); for (const [a, b] of opt(lst, v, vide)) s.append(h('option', { value: a, selected: a === (v || '') }, b)); };
      sel(ds, hh.datastores.map((d) => d.name), ds.value || cur.datastore);
      for (const o of ds.options) { const d = hh.datastores.find((x) => x.name === o.value); if (d) o.textContent = d.name + ' · ' + K.t('{b} libres', { b: K.bytes(d.free) }); }
      sel(net, hh.networks, net.value || cur.network, 'réseau de la source');
      sel(tnet, hh.networks, tnet.value || cur.test_network, 'aucun (test refusé)');
    };
    const dsI = K.input({ value: cur.datastore || '', maxlength: 200 }), netI = K.input({ value: cur.network || '', maxlength: 200 }), tnetI = K.input({ value: cur.test_network || '', maxlength: 200 });
    if (hosts) { host.addEventListener('change', remplir); remplir(); }
    const suf = K.input({ value: cur.suffix === undefined ? '-pca' : cur.suffix, maxlength: 20 });
    const isole = K.check('Réseau de test déclaré isolé', !!cur.test_network_isolated, {}, 'Pour un segment NSX ou un groupe de ports dont kastel ne peut pas vérifier l\'isolement. L\'administrateur en répond : un réseau relié au reste exposerait la copie de test à la production.');
    const mode = K.choices([{ value: 'local', icon: 'hard-drive', title: K.t('Local'), text: K.t('l\'appliance voit les datastores des deux VM'), tone: 'protect' },
      { value: 'mandataire', icon: 'server-cog', title: K.t('Mandataire du site B'), text: K.t(proxy ? 'VM Linux du site B qui écrit les disques' : 'mandataire non configuré'), tone: 'protect', disabled: !proxy }],
    vm.mode || 'local');
    const boxManuel = h('div', { class: 'form' },
      K.note('La réplique est créée dans le même vCenter, sur l\'hôte, le datastore et le réseau du site B. Elle est amorcée depuis le dernier point de sauvegarde, puis tenue à jour par des passes incrémentales à la fréquence du RPO PCA du niveau.', 'info'),
      hosts ? null : K.note('Inventaire du vCenter indisponible : saisir les noms exacts.', 'warn'),
      h('div', { class: 'form-grid' }, K.field('Hôte du site B', host), K.field('Datastore', hosts ? ds : dsI)),
      h('div', { class: 'form-grid' }, K.field('Réseau de production', hosts ? net : netI, 'Vide : réseau de la source.'), K.field('Réseau de test isolé', hosts ? tnet : tnetI, 'Sans uplink : un réseau relié au reste est refusé au test.')),
      isole.el,
      K.field('Suffixe du nom de la réplique', suf, K.t('Réplique nommée {n}', { n: vm.vm_name + (suf.value || '') })),
      h('div', { class: 'label-upper' }, 'Mode de copie'), mode);
    const boxSite = h('div', { class: 'form' },
      K.note('La cible est tirée du site de reprise : chaque réseau, datastore, dossier et pool de la VM est remplacé par sa correspondance sur le site B, sinon par la valeur par défaut du site. Un réseau sans correspondance ni réseau par défaut est refusé.', 'info'),
      K.field('Site de reprise', siteSel), siteInfo, siteMode);
    const montrer = () => { boxSite.hidden = quoi !== 'site'; boxManuel.hidden = quoi !== 'manuel'; };
    const quoiCh = mesSites.length ? K.choices([{ value: 'site', icon: 'waypoints', title: K.t('Site de reprise'), text: K.t('correspondances A → B, second vCenter possible'), tone: 'protect' },
      { value: 'manuel', icon: 'pencil', title: K.t('Cible manuelle'), text: K.t('hôte, datastore et réseau dans le même vCenter'), tone: 'protect' }], quoi, (v) => { quoi = v; montrer(); }) : null;
    montrer();
    if (mesSites.length) dessinerSite();
    K.modal(K.t('Cible PCA de {v}', { v: vm.vm_name }), h('div', { class: 'form' },
      quoiCh, !mesSites.length && K.can('admin') ? h('p', { class: 'field-hint' }, K.t('Aucun site de reprise ne part du vCenter de cette VM : en déclarer un (Réplique PCA, Sites de reprise) pour répliquer vers un second vCenter.')) : null,
      boxSite, boxManuel,
      vm.state && vm.state !== 'inventoriee' && vm.state !== 'migree' ? K.note(K.t('Réplique en état « {e} » : cible et mode ne changent plus.', { e: K.t((ETATS[vm.state] || [vm.state])[0]) }), 'warn') : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        if (quoi === 'site') {
          if (!siteSel.value) { K.toast('Choisir le site de reprise.', 'error'); return true; }
          await K.put(API + '/pca/' + enc(vm.vm_uuid), { site_id: siteSel.value, mode: siteModeVal });
          K.toast('Cible PCA enregistrée : la réplique est créée à la prochaine passe.', 'ok'); if (after) after(); else K.refresh();
          return;
        }
        const v = (s, i) => (hosts ? s.value : i.value.trim()) || null;
        await K.put(API + '/pca/' + enc(vm.vm_uuid), { host: hosts ? host.value : host.value.trim(), datastore: v(ds, dsI), network: v(net, netI), test_network: v(tnet, tnetI), suffix: suf.value.trim(), mode: mode.val(), test_network_isolated: isole.input.checked });
        K.toast('Cible PCA enregistrée : la réplique est créée à la prochaine passe.', 'ok'); if (after) after(); else K.refresh();
      } }], { wide: true, icon: 'server', tone: 'protect' });
  };

  /* Mandataire qui servira une réplique dans le vCenter vcid (meme : vCenter de la source). */
  async function mandatairePour(vcid, meme) {
    const a = await K.get(API + '/pca-proxy?vcenter_id=' + enc(vcid)).catch(() => null);
    return a || (meme ? K.get(API + '/pca-proxy').catch(() => null) : null);
  }
  const vcNom = (vcs, id) => ((vcs || []).find((v) => v.id === id) || {}).host || id || '—';

  async function editMandataire(m, vcs) {
    m = m || {};
    vcs = vcs || await K.get('/api/v1/vcenters').catch(() => []);
    // vCenter toujours envoyé : un mandataire sans vCenter est refusé dès que plusieurs vCenter sont déclarés
    const vc = K.select(vcs.map((v) => [v.id, v.host]), m.vcenter_id || (vcs[0] || {}).id, { disabled: !!(m.host && m.vcenter_id) });
    const f = { vm_moid: K.input({ value: m.vm_moid || '', maxlength: 20, spellcheck: 'false' }), host: K.input({ value: m.host || '', maxlength: 253, spellcheck: 'false' }),
      port: K.input({ type: 'number', min: 1, max: 65535, value: m.port || 22, class: 'input input-num' }), username: K.input({ value: m.username || 'root', maxlength: 32, spellcheck: 'false' }),
      agent_path: K.input({ value: m.agent_path || '', maxlength: 220, spellcheck: 'false' }) };
    const hk = choixCleHote(() => f.host.value.trim(), () => f.port.value, m.host_key || null);
    let cle = '';
    try { cle = (await K.get(API + '/pca-proxy/ssh-key')).public_key; } catch (_) { /* administrateur seulement */ }
    const ra = K.reauthField();
    K.modal('Mandataire du site B', h('div', { class: 'form' },
      K.note('VM Linux du site B qui reçoit les disques de la réplique et exécute l\'agent de réplication. kastel s\'y connecte en SSH avec sa clé ; l\'agent refuse tout disque monté ou utilisé.', 'info'),
      K.field('vCenter du site B', vc, m.host ? 'Le vCenter d\'un mandataire ne change pas : en déclarer un autre pour un autre vCenter.' : 'Un mandataire par vCenter du site B : il reçoit les disques des répliques créées dans ce vCenter.'),
      h('div', { class: 'form-grid' }, K.field('VM du mandataire (identifiant vCenter)', f.vm_moid, 'Forme vm-N, par exemple vm-123.'), K.field('Adresse SSH', f.host, 'Une adresse de cette VM, relevée par les VMware Tools.'), K.field('Port', f.port)),
      h('div', { class: 'form-grid' }, K.field('Compte', f.username, 'root, ou compte avec sudo sans mot de passe limité à l\'agent.'), K.field('Chemin de l\'agent', f.agent_path, 'Vide : chemin livré.')),
      cle ? K.field('Clé publique de kastel (authorized_keys du compte)', cleBox(cle)) : null,
      h('div', { class: 'label-upper' }, 'Clé d\'hôte du mandataire'), hk.el,
      K.note('Non modifiable tant qu\'une réplique en mode mandataire n\'est pas revenue à l\'état « Inventoriée ».', 'info'),
      reauthVisible() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        const k = hk.value();
        if (!k) { K.toast('Relever la clé d\'hôte du mandataire, puis confirmer son empreinte.', 'error'); return true; }
        await K.put(API + '/pca-proxy', { vm_moid: f.vm_moid.value.trim(), host: f.host.value.trim(), port: +f.port.value || 22, username: f.username.value.trim() || 'root', host_key: k, agent_path: f.agent_path.value.trim() || null, vcenter_id: vc.value, totp: reauthValue(ra) });
        K.toast('Mandataire enregistré.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'server-cog', tone: 'protect' });
  }

  /* ================================================================== sites de reprise (second vCenter possible)
     Site = vCenter de la source (A), vCenter du site B, valeurs par défaut du site B et correspondances A → B. Les
     listes proposées viennent de l'inventaire des deux vCenter ; un nom absent de l'inventaire reste saisissable. */
  const CORR = [['networks', 'Réseaux', 'network'], ['datastores', 'Datastores', 'database'], ['folders', 'Dossiers', 'folder'], ['pools', 'Pools de ressources', 'layers']];
  let nDl = 0;
  const datalist = (vals) => { const id = 'kc-dl-' + (++nDl); return { id, el: h('datalist', { id }, [...new Set(vals)].sort().map((v) => h('option', { value: v }))) }; };
  /* Inventaire d'un vCenter pour les listes : hôtes (datastores, réseaux), dossiers, pools ; null si indisponible. */
  async function inventaire(vcid) {
    if (!vcid) return null;
    const [hosts, folders, pools] = await Promise.all(['hosts', 'folders', 'pools'].map((k) => K.get('/api/v1/vcenters/' + enc(vcid) + '/' + k).catch(() => null)));
    if (!hosts && !folders && !pools) return null;
    const hs = hosts || [];
    return { hosts: hs.map((x) => x.name), datastores: hs.flatMap((x) => x.datastores.map((d) => d.name)), networks: hs.flatMap((x) => x.networks),
      folders: (folders || []).filter((x) => x.kind !== 'datacenter').map((x) => x.path), pools: (pools || []).map((x) => x.path) };
  }

  async function editSite(st, vcs, after) {
    st = st || {};
    vcs = vcs || await K.get('/api/v1/vcenters');
    if (!vcs.length) { K.toast('Ajouter d\'abord un vCenter.', 'warn'); return; }
    const src = K.select(vcs.map((v) => [v.id, v.host]), st.source_vcenter_id || vcs[0].id);
    const dst = K.select(vcs.map((v) => [v.id, v.host]), st.target_vcenter_id || (vcs[1] || vcs[0]).id);
    const inp = (v, max) => K.input({ value: v || '', maxlength: max || 80, spellcheck: 'false' });
    const f = { name: inp(st.name, 63), host: inp(st.host), datastore: inp(st.datastore), folder: inp(st.folder), pool: inp(st.pool),
      network: inp(st.network), test_network: inp(st.test_network), suffix: inp(st.suffix === undefined ? '-pca' : st.suffix, 20) };
    const isole = K.check('Réseau de test déclaré isolé', !!st.test_network_isolated, {}, 'Pour un segment NSX ou un groupe de ports dont kastel ne peut pas vérifier l\'isolement. L\'administrateur en répond.');
    const lists = h('div', { hidden: true });
    let invA = null, invB = null;
    const lier = (i, dl) => { lists.append(dl.el); i.setAttribute('list', dl.id); };
    const corr = {};
    const tables = {};
    const ligneCorr = (k, a, b) => {
      const ia = inp(a), ib = inp(b);
      ia.setAttribute('aria-label', K.t('Site A')); ib.setAttribute('aria-label', K.t('Site B'));
      if (invA && invA[k]) lier(ia, datalist(invA[k]));
      if (invB && invB[k]) lier(ib, datalist(invB[k]));
      const row = h('div', { class: 'kc-map' }, ia, K.icon('arrow-right', 'ico-sm'), ib,
        K.btn('', () => { row.remove(); corr[k].splice(corr[k].indexOf(r), 1); }, 'btn-sm btn-ghost', { 'aria-label': K.t('Retirer la correspondance'), title: K.t('Retirer la correspondance') }, 'trash-2'));
      const r = { row, get: () => [ia.value.trim(), ib.value.trim()] };
      corr[k].push(r); tables[k].append(row);
    };
    const panes = CORR.map(([k, lbl, ic]) => {
      corr[k] = []; tables[k] = h('div', { class: 'kc-maps' });
      return [k, K.t(lbl), h('div', { class: 'form' },
        h('div', { class: 'kc-map kc-map-head' }, h('span', {}, K.t('Site A (source)')), h('span'), h('span', {}, K.t('Site B (réplique)')), h('span')),
        tables[k], h('div', { class: 'btn-row' }, K.btn('Ajouter une correspondance', () => ligneCorr(k), 'btn-sm', {}, 'plus'))), ic];
    });
    const remplirCorr = () => {
      for (const [k] of CORR) {
        const cur = corr[k].length ? corr[k].map((r) => r.get()) : Object.entries((st.maps || {})[k] || {});
        corr[k] = []; K.clear(tables[k]);
        cur.forEach(([a, b]) => ligneCorr(k, a, b));
      }
    };
    const etatInv = h('div');
    const charger = async () => {
      K.clear(etatInv).append(K.loading('Lecture de l\'inventaire des deux vCenter…'));
      [invA, invB] = await Promise.all([inventaire(src.value), inventaire(dst.value)]);
      K.clear(lists);
      for (const [k, i] of [['hosts', f.host], ['datastores', f.datastore], ['folders', f.folder], ['pools', f.pool], ['networks', f.network], ['networks', f.test_network]]) {
        if (invB && invB[k]) lier(i, datalist(invB[k])); else i.removeAttribute('list');
      }
      remplirCorr();
      K.clear(etatInv);
      if (!invA || !invB) etatInv.append(K.note('Inventaire d\'un vCenter indisponible : saisir les noms exacts (chemins complets pour les dossiers et pools, ex. DC2/Reprise).', 'warn'));
    };
    src.addEventListener('change', charger); dst.addEventListener('change', charger);
    const ra = K.reauthField();
    const general = h('div', { class: 'form' },
      K.field('Nom du site', f.name),
      h('div', { class: 'form-grid' }, K.field('vCenter de la source (site A)', src), K.field('vCenter du site B', dst, 'Un autre vCenter : réplique en mode mandataire (un mandataire déclaré pour ce vCenter).')),
      etatInv,
      h('div', { class: 'label-upper' }, 'Valeurs par défaut du site B'),
      h('div', { class: 'form-grid' }, K.field('Hôte', f.host), K.field('Datastore', f.datastore, 'Pour un datastore de la VM sans correspondance.')),
      h('div', { class: 'form-grid' }, K.field('Dossier', f.folder, 'Facultatif : chemin complet du dossier de VM.'), K.field('Pool de ressources', f.pool, 'Facultatif : chemin complet du pool.')),
      h('div', { class: 'form-grid' }, K.field('Réseau par défaut', f.network, 'Vide : chaque réseau de la VM doit avoir sa correspondance.'), K.field('Réseau de test isolé', f.test_network, 'Sans uplink : un réseau relié au reste est refusé au test.')),
      isole.el, K.field('Suffixe du nom des répliques', f.suffix));
    const m = K.modal(st.id ? K.t('Site de reprise {n}', { n: st.name }) : 'Nouveau site de reprise', h('div', { class: 'form' },
      K.panes([['general', K.t('Site B'), general, 'waypoints'], ...panes], 'general'), lists,
      st.replicas ? K.note(K.t('{n} réplique(s) utilisent ce site : ses vCenter ne changent plus ; les autres valeurs valent pour les répliques amorcées ensuite.', { n: st.replicas }), 'info') : null,
      reauthVisible() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: st.id ? 'Enregistrer' : 'Créer', kind: 'btn-primary', icon: 'save', action: async () => {
        const maps = {};
        for (const [k] of CORR) maps[k] = Object.fromEntries(corr[k].map((r) => r.get()).filter(([a, b]) => a && b));
        const v = (i) => i.value.trim() || null;
        const body = { name: f.name.value.trim(), source_vcenter_id: src.value, target_vcenter_id: dst.value, host: f.host.value.trim(), datastore: f.datastore.value.trim(),
          folder: v(f.folder), pool: v(f.pool), network: v(f.network), test_network: v(f.test_network), test_network_isolated: isole.input.checked, suffix: f.suffix.value.trim(), maps, totp: reauthValue(ra) };
        if (st.id) await K.put(API + '/pca-sites/' + enc(st.id), body); else await K.post(API + '/pca-sites', body);
        K.toast(st.id ? 'Site de reprise enregistré.' : 'Site de reprise créé.', 'ok'); if (after) after(); else K.refresh();
      } }], { wide: true, icon: 'waypoints', tone: 'protect' });
    m.box.classList.add('kc-site');
    charger();
  }

  function cartesSites(sites, vcs, lst) {
    const util = (x) => lst.filter((r) => (r.target || {}).site_id === x.id).length;
    sites.forEach((x) => { x.replicas = util(x); });
    const nb = (x, k) => Object.keys((x.maps || {})[k] || {}).length;
    return K.card('Sites de reprise', h('div', {},
      K.table([{ label: 'Site', render: (x) => h('b', {}, x.name) },
        { label: 'Site A → site B', render: (x) => h('span', { class: 'kc-inl' }, vcNom(vcs, x.source_vcenter_id), K.icon('arrow-right', 'ico-sm'), vcNom(vcs, x.target_vcenter_id),
          x.source_vcenter_id !== x.target_vcenter_id ? K.pill('autre vCenter', 'info', 'git-compare-arrows') : null) },
        { label: 'Par défaut', render: (x) => h('span', { class: 'mono-sm' }, [x.host, x.datastore].join(' · ')) },
        { label: 'Correspondances', render: (x) => h('span', { class: 'kc-inl' }, CORR.map(([k, , ic]) => h('span', { class: 'kc-inl', title: K.t(CORR.find((c) => c[0] === k)[1]) }, K.icon(ic, 'ico-sm'), String(nb(x, k))))) },
        { label: 'Réseau de test', render: (x) => x.test_network ? x.test_network + (x.test_network_isolated ? ' · ' + K.t('déclaré isolé') : '') : K.pill('aucun : test refusé', 'warn') },
        { label: 'Répliques', render: (x) => String(x.replicas) },
        { label: '', cls: 'num', render: (x) => K.can('admin') ? h('span', { class: 'btn-row' }, K.btn('Modifier', () => editSite(x, vcs), 'btn-sm', {}, 'pencil'),
          K.btn('', () => K.confirmDanger('Retirer le site de reprise', K.t('Le site {n} est retiré de kastel. Refusé tant que des répliques l\'utilisent.', { n: x.name }), x.name, async (_, totp) => {
            await K.api('DELETE', API + '/pca-sites/' + enc(x.id), { totp: totp || null }); K.toast('Site de reprise retiré.', 'ok'); K.refresh();
          }), 'btn-sm btn-ghost', Object.assign({ 'aria-label': K.t('Retirer {n}', { n: x.name }) }, x.replicas ? { disabled: true, title: K.t('Des répliques utilisent ce site : les retirer d\'abord.') } : { title: K.t('Retirer') }), 'trash-2')) : null }],
      sites, { compact: true, empty: 'Aucun site de reprise : la cible de chaque réplique est saisie à la main, dans le vCenter de la source.' }),
      h('p', { class: 'field-hint' }, K.t('Un site de reprise donne la cible des répliques de tout un vCenter : valeurs par défaut du site B et correspondances des réseaux, datastores, dossiers et pools. Le site B peut être dans un second vCenter (mode mandataire).'))),
    K.can('admin') ? [K.btn('Nouveau site de reprise…', () => editSite(null, vcs), 'btn-sm', {}, 'plus')] : null, 'waypoints');
  }

  function cartesMandataires(proxies, vcs) {
    return K.card('Mandataires du site B', proxies.length ? K.table([
      { label: 'vCenter du site B', render: (m) => m.vcenter_id ? vcNom(vcs, m.vcenter_id) : h('span', { class: 'muted' }, K.t('vCenter de la source')) },
      { label: 'VM', render: (m) => h('span', { class: 'mono-sm' }, m.vm_moid) },
      { label: 'Connexion SSH', render: (m) => h('span', { class: 'mono-sm' }, document.createTextNode(m.username + '@' + m.host + (m.port !== 22 ? ':' + m.port : ''))) },
      { label: 'Clé d\'hôte épinglée', render: (m) => h('span', { class: 'mono-sm' }, (m.host_key || '').split(' ')[0]) },
      { label: 'Agent', render: (m) => h('span', { class: 'mono-sm wrap' }, m.agent_path) },
      { label: '', cls: 'num', render: (m) => K.can('admin') ? K.btn('Modifier', () => editMandataire(m, vcs), 'btn-sm', {}, 'pencil') : null }], proxies, { compact: true })
      : h('p', { class: 'muted' }, K.t('Non configuré : seule la copie locale est possible (l\'appliance doit voir les datastores des deux VM).')),
    K.can('admin') ? [K.btn('Ajouter un mandataire…', () => editMandataire(null, vcs), 'btn-sm', {}, 'plus'),
      K.btn('Clé publique', () => clePublique(API + '/pca-proxy/ssh-key', 'Clé publique de kastel pour le mandataire', 'À poser dans le fichier authorized_keys du compte du mandataire.'), 'btn-sm btn-ghost', {}, 'key-round')] : null, 'server-cog');
  }

  /* Actions d'une réplique selon son état (opérateur : synchro et test ; administrateur : le reste). */
  function actionsPca(r, after) {
    const st = r.state, a = [];
    if (K.can('operator')) {
      if (permis('sync', st)) a.push(K.btn(st === 'basculee' ? 'Synchroniser (sens inverse)' : st === 'inventoriee' ? 'Amorcer la réplique' : 'Synchroniser', () => opSimple(r, 'sync', after), st === 'inventoriee' ? 'btn-primary' : '', {}, 'refresh-cw'));
      if (permis('test', st)) a.push(K.btn('Tester…', () => opSimple(r, 'test', after), '', {}, 'badge-check'));
      if (permis('test-cancel', st)) a.push(K.btn('Terminer le test', () => opSimple(r, 'test-cancel', after), 'btn-primary', {}, 'circle-check'));
    }
    if (K.can('admin')) {
      if (permis('cutover', st)) a.push(K.btn('Basculer…', () => opCritique(r, 'cutover', after), 'btn-danger', {}, 'route'));
      if (permis('rollback', st)) a.push(K.btn('Retour arrière…', () => opCritique(r, 'rollback', after), 'btn-danger', {}, 'undo-2'));
      if (permis('confirm-return', st)) a.push(K.btn('Confirmer le retour…', () => opCritique(r, 'confirm-return', after), 'btn-danger', {}, 'circle-check'));
      if (permis('confirm', st)) a.push(K.btn('Confirmer la bascule…', () => opCritique(r, 'confirm', after), 'btn-danger', {}, 'circle-check'));
      if (st === 'inventoriee' || st === 'migree') a.push(K.btn('Modifier la cible…', () => K.pcaTarget(r, after), '', {}, 'pencil'));
      if (['inventoriee', 'synchro', 'migree'].includes(st)) a.push(K.btn('Retirer', () => K.confirmDanger('Retirer la réplique', K.t('kastel oublie la réplique de {v} : plus aucune passe. La VM réplique {r} reste dans vCenter, éteinte et verrouillée.', { v: r.vm_name, r: r.replica_name || '—' }), r.vm_name, async () => {
        await K.del(API + '/pca/' + enc(r.vm_uuid)); K.toast('Réplique retirée.', 'ok'); after();
      }), 'btn-ghost', {}, 'unlink'));
    }
    return a;
  }

  let ctxPca = { sites: [], vcs: [] };
  function detailPca(r) {
    const c = r.target || {};
    const site = c.site_id ? ctxPca.sites.find((x) => x.id === c.site_id) : null;
    return h('div', {},
      h('p', { class: 'muted' }, K.t((ETATS[r.state] || [])[3] || '')),
      cycle(r.state),
      r.last_error ? K.note(K.t('Dernière erreur : {e}', { e: K.t(r.last_error) }), 'danger') : null,
      K.summary([['Réplique', r.replica_name || K.t('créée à la première synchronisation')],
        c.site_id ? ['Site de reprise', site ? site.name : K.pill('site retiré', 'warn')] : null,
        ['vCenter de la réplique', h('span', { class: 'btn-row' }, vcNom(ctxPca.vcs, r.vcenter_id_replica || c.vcenter_id || r.vcenter_id), r.cross_vcenter ? K.pill('autre vCenter', 'info', 'git-compare-arrows') : null)],
        ['Site B', [c.host, c.datastore].filter(Boolean).join(' · ') || '—'],
        ['Réseau', c.network || K.t('réseau de la source')], ['Réseau de test', c.test_network ? h('span', {}, c.test_network, c.test_network_isolated ? ' · ' + K.t('déclaré isolé') : '') : K.pill('aucun : test refusé', 'warn')],
        ['Mode de copie', K.t(r.mode === 'mandataire' ? 'mandataire du site B' : 'local')],
        ['Dernière passe', r.last_sync ? K.date(r.last_sync) + (r.last_sync_ok === false ? ' · ' + K.t('échec') : '') : K.t('aucune')],
        ['Volume de la dernière passe', r.last_bytes ? K.bytes(r.last_bytes) : '—'], ['Disques', String(r.disks || 0)],
        ['Verrous de démarrage', h('span', { class: 'btn-row' }, r.source_locked ? K.pill('source verrouillée', 'info', 'lock') : null, r.replica_locked ? K.pill('réplique verrouillée', 'info', 'lock') : null, !r.source_locked && !r.replica_locked ? K.t('aucun') : null)]]));
  }

  K.pages.pca = {
    title: 'Réplique PCA',
    async render(el) {
      const [lst, proxies, rapport, sites, vcs] = await Promise.all([K.get(API + '/pca'), K.can('operator') ? K.get(API + '/pca-proxies').catch(() => []) : [], K.get(API + '/report').catch(() => ({ vms: [] })),
        K.get(API + '/pca-sites').catch(() => []), K.get('/api/v1/vcenters').catch(() => [])]);
      ctxPca = { sites, vcs };
      const vus = new Set(lst.map((r) => r.vm_uuid));
      const vms = await K.get('/api/v1/vms').catch(() => []);
      const vc = {}; for (const v of vms) vc[v.uuid] = v.vcenter_id;
      // vCenter de la réplique (public() de la réplique) gardé à part : vcenter_id devient celui de la VM source
      lst.forEach((r) => { r.vcenter_id_replica = r.vcenter_id; r.vcenter_id = vc[r.vm_uuid]; });
      const attente = rapport.vms.filter((v) => v.pca && v.pca.requested && !vus.has(v.uuid) && !/^(pve|hv)-/.test(v.uuid))
        .map((v) => ({ vm_uuid: v.uuid, vm_name: v.name, vcenter_id: vc[v.uuid], level: v.level, target: v.pca.target || {} }));
      const n = (f) => lst.filter(f).length;
      el.append(K.pageHead(null, 'Copie tenue à jour d\'une VM sur le site B, prête à démarrer en quelques minutes. Synchroniser et tester : opérateur ; basculer, revenir et confirmer : administrateur, nom de la VM retapé. Jamais les deux VM allumées sur leur réseau en même temps.',
        [K.can('admin') ? K.btn('Nouveau site de reprise…', () => editSite(null, vcs), '', {}, 'waypoints') : null],
        { stats: [[null, String(lst.length), 'répliques'], [null, String(n((r) => r.up_to_date)), 'à jour'], [null, String(n((r) => r.last_error && r.last_sync_ok === false)), 'en échec'], [null, String(n((r) => r.state === 'basculee' || r.state === 'retour')), 'basculées']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'pca'));
      el.append(cartesSites(sites, vcs, lst));
      if (K.can('operator')) el.append(cartesMandataires(proxies, vcs));
      const after = () => K.refresh();
      K.master(el, {
        search: true,
        filters: [{ key: 'ko', label: 'En défaut', icon: 'triangle-alert', test: (r) => !!r.state && !r.up_to_date && r.state !== 'migree' }, { key: 'bas', label: 'Basculées', icon: 'route', test: (r) => r.state === 'basculee' || r.state === 'retour' }],
        groups: [
          { key: 'a', title: 'PCA demandé, sans cible', icon: 'circle-help', items: attente, id: (v) => v.vm_uuid, cols: 2, hideIfEmpty: true,
            row: (v) => ({ icon: 'monitor', tone: 'protect', name: v.vm_name, sub: v.level ? K.t('Niveau {n}', { n: v.level[0].toUpperCase() + v.level.slice(1) }) : '', cols: [['Cible', K.t('à définir')], ['Mode', '—']], end: [K.pill('PRA seul', 'warn', 'triangle-alert')] }) },
          { key: 'r', title: 'Répliques', icon: 'server', items: lst, id: (r) => r.vm_uuid, cols: 2,
            empty: K.empty('server', 'Aucune réplique', 'Demander le PCA d\'une VM (niveau Gold ou Platinum, ou case PCA de la VM), puis définir sa cible sur le site B.', null, true),
            row: (r) => ({ icon: 'server', tone: 'protect', name: r.vm_name, sub: [r.replica_name, (r.target || {}).host].filter(Boolean).join(' · '),
              cols: [['Dernière passe', r.last_sync ? K.ago(r.last_sync) : '—'], ['Mode', K.t(r.mode === 'mandataire' ? 'mandataire' : 'local')]],
              end: [etatPill(r.state), fraicheur(r)] }) }],
        detail(r, g) {
          if (g.key === 'a') {
            return { icon: 'monitor', tone: 'protect', title: r.vm_name, sub: K.t('PCA demandé'), status: [K.pill('PRA seul', 'warn', 'triangle-alert')],
              body: K.note('Le PCA est demandé pour cette VM mais aucune cible n\'est définie : elle reste protégée par la sauvegarde et la copie hors site seulement.', 'warn'),
              actions: K.can('admin') ? [K.btn('Définir la cible…', () => K.pcaTarget(r, after), 'btn-primary', {}, 'server')] : null };
          }
          return { icon: 'server', tone: 'protect', title: r.vm_name, sub: r.replica_name ? K.t('réplique {r}', { r: r.replica_name }) : null, status: [etatPill(r.state), fraicheur(r)],
            body: detailPca(r), actions: actionsPca(r, after) };
        },
      });
      K.autoRefresh(30000);
    }
  };

  /* Bloc « Réplique PCA » du panneau Reprise d'une VM. */
  const bloc = (el) => { el.classList.add('kc-vm'); return el; };
  K.pcaVmBlock = function (d, after) {
    const r = d.pca && d.pca.replica;
    if (!d.pca || !d.pca.requested) return null;
    const lien = h('a', { href: '#/pca?sel=' + enc('r:' + d.uuid) }, K.t('Ouvrir dans Réplique PCA'));
    if (!r) {
      return bloc(K.dsection('Réplique PCA', 'server', K.note('PCA demandé, aucune cible définie : la VM reste en PRA seul.', 'warn'),
        K.can('admin') && d.vm && d.vm.vcenter_id && !/^(pve|hv)-/.test(d.uuid) ? h('div', { class: 'btn-row' }, K.btn('Définir la cible…', () => K.pcaTarget({ vm_uuid: d.uuid, vm_name: d.name, vcenter_id: d.vm.vcenter_id, target: d.pca.target || {} }, after), 'btn-sm', {}, 'server')) : null));
    }
    return bloc(K.dsection('Réplique PCA', 'server', h('div', { class: 'btn-row' }, etatPill(r.state), fraicheur(r), r.cross_vcenter ? K.pill('autre vCenter', 'info', 'git-compare-arrows') : null),
      K.summary([['Réplique', r.replica_name || '—'], ['Dernière passe', r.last_sync ? K.date(r.last_sync) : K.t('aucune')]]),
      r.last_error ? K.note(K.t(r.last_error), 'danger') : null, h('p', {}, lien)));
  };

  /* ================================================================== adresses à la reprise */
  const ipv4 = (s) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); return m && m.slice(1).every((x) => +x <= 255) ? m.slice(1).map(Number) : null; };
  const cidr = (s) => { const [a, p] = String(s || '').trim().split('/'); const ip = ipv4(a || ''); const n = +p; return ip && p !== undefined && /^\d+$/.test(p) && n >= 0 && n <= 32 ? { ip, n } : null; };
  /* Exemple de traduction d'une règle (la partie hôte est gardée) : première adresse utile du réseau source. */
  function exemple(src, dst) {
    const a = cidr(src), b = cidr(dst);
    if (!a || !b) return K.t('réseaux en notation CIDR, par exemple 10.1.20.0/24');
    if (a.n !== b.n) return K.t('réseaux de tailles différentes (/{a} et /{b}) : refusé', { a: a.n, b: b.n });
    const num = (ip) => ((ip[0] << 24) >>> 0) + (ip[1] << 16) + (ip[2] << 8) + ip[3];
    const txt = (v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
    const mask = a.n ? (0xffffffff << (32 - a.n)) >>> 0 : 0;
    const hote = a.n >= 31 ? 0 : Math.min(15, Math.max(1, 2 ** (32 - a.n) - 2));
    return K.t('exemple : {a} devient {b}', { a: txt(((num(a.ip) & mask) >>> 0) + hote), b: txt(((num(b.ip) & mask) >>> 0) + hote) });
  }

  async function editRegles(cur) {
    const list = h('div', { class: 'form' });
    const rows = [];
    const add = (r) => {
      r = r || { name: '', source: '', target: '', gateway: '', dns: [], network: '' };
      const f = { name: K.input({ value: r.name, maxlength: 63, 'aria-label': 'Nom de la règle' }), source: K.input({ value: r.source, maxlength: 43, spellcheck: 'false' }),
        target: K.input({ value: r.target, maxlength: 43, spellcheck: 'false' }), gateway: K.input({ value: r.gateway || '', maxlength: 15, spellcheck: 'false' }),
        dns: K.input({ value: (r.dns || []).join(', '), maxlength: 80, spellcheck: 'false' }), network: K.input({ value: r.network || '', maxlength: 80 }) };
      const ex = h('div', { class: 'field-hint kc-ex' });
      const maj = () => { ex.textContent = exemple(f.source.value, f.target.value); };
      f.source.addEventListener('input', maj); f.target.addEventListener('input', maj); maj();
      const row = h('div', { class: 'window-row' },
        h('div', { class: 'form-grid' }, K.field('Nom', f.name), K.field('Réseau d\'origine', f.source, 'Par exemple 10.1.20.0/24.'), K.field('Réseau de reprise', f.target, 'Même taille, par exemple 10.2.20.0/24.')), ex,
        h('div', { class: 'form-grid' }, K.field('Passerelle', f.gateway, 'Dans le réseau de reprise, par exemple 10.2.20.254.'), K.field('DNS', f.dns, '4 au plus, séparés par des virgules.'), K.field('Groupe de ports de reprise', f.network, 'Facultatif : la règle ne vaut que pour une carte sur ce réseau.')),
        K.btn('Retirer', () => { row.remove(); rows.splice(rows.indexOf(o), 1); }, 'btn-sm btn-ghost', {}, 'trash-2'));
      const o = { get: () => ({ name: f.name.value.trim(), source: f.source.value.trim(), target: f.target.value.trim(), gateway: f.gateway.value.trim() || null, dns: K.lines(f.dns.value).slice(0, 4), network: f.network.value.trim() || null }) };
      rows.push(o); list.append(row);
    };
    cur.forEach((r) => add(r));
    if (!cur.length) add();
    K.modal('Règles d\'adressage', h('div', {},
      K.note('Une adresse de la VM dans le réseau d\'origine garde sa partie hôte dans le réseau de reprise. Les deux réseaux ont donc la même taille. Une adresse fixée dans un plan de reprise passe avant les règles ; une adresse hors de toute règle n\'est pas touchée.', 'info'),
      list, K.btn('Ajouter une règle', () => add(), 'btn-sm', {}, 'plus')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        await K.put(API + '/reip/rules', { rules: rows.map((r) => r.get()) });
        K.toast('Règles enregistrées.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'route', tone: 'protect' });
  }

  const ORIGINE = { plan: 'plan de reprise', reprise: 'plan de reprise', pca: 'bascule PCA', 'pca-retour': 'retour PCA' };
  const REIP_ETAT = { 'appliqué': ['ok', 'circle-check'], 'annulé': ['off', 'undo-2'], 'échec': ['danger', 'circle-x'], 'sans objet': ['off', 'circle-minus'] };
  const reipPill = (s) => { const [k, i] = REIP_ETAT[s] || ['off']; return K.pill(K.t(s), k, i); };
  const changements = (j) => h('div', { class: 'kc-chg' }, (j.changes || []).map((c) => h('div', { class: 'mono' },
    (c.old || {}).ip + '/' + (c.old || {}).prefix, ' ', K.icon('arrow-right', 'ico-sm'), ' ', (c.new || {}).ip + '/' + (c.new || {}).prefix,
    c.new && c.new.gateway ? h('span', { class: 'muted' }, ' · ' + K.t('passerelle {g}', { g: c.new.gateway })) : null)));

  function revenir(j, after) {
    const ra = K.reauthField();
    K.modal(K.t('Revenir à l\'adresse d\'origine de {v}', { v: j.vm_name }), h('div', { class: 'form' },
      K.note(h('div', {}, K.t('kastel relit, dans la VM, l\'enregistrement fait au changement d\'adresse et rétablit la configuration d\'origine (adresses, passerelle, DNS) par les VMware Tools :'), changements(j),
        h('strong', {}, K.t('Vérifier qu\'aucune autre machine n\'utilise déjà l\'adresse d\'origine sur ce réseau.'))), 'warn'),
      reauthVisible() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Revenir à l\'adresse d\'origine', kind: 'btn-danger-fill', icon: 'undo-2', action: async () => {
        const r = await K.post(API + '/reip/journal/' + enc(j.id) + '/undo', { totp: reauthValue(ra) });
        K.watchSession(r.session, K.t('Retour de l\'adresse : {v}', { v: j.vm_name }), { icon: 'undo-2', onDone: after });
      } }], { icon: 'undo-2', tone: 'danger' });
  }

  function tableJournal(rows, after, opts = {}) {
    const cols = [{ label: 'Le', render: (j) => h('span', { class: 'kc-inl' }, K.date(j.at)) }];
    if (!opts.vm) cols.push({ label: 'VM', render: (j) => h('span', { class: 'kc-inl' }, j.vm_name) });
    cols.push({ label: 'Origine', render: (j) => K.t(ORIGINE[j.origin] || j.origin) }, { label: 'Changement', render: changements },
      { label: 'État', render: (j) => h('span', {}, reipPill(j.state),
        j.detail && j.detail.confirmed === false ? h('div', {}, K.pill('non confirmé par vCenter', 'warn', 'triangle-alert')) : null,
        j.detail && (j.detail.not_seen || []).length ? h('div', { class: 'muted' }, K.t('non vues par les VMware Tools : {a}', { a: j.detail.not_seen.join(', ') })) : null,
        j.undone_at ? h('div', { class: 'muted' }, K.t('rétablie le {d}', { d: K.date(j.undone_at) })) : null) });
    if (!opts.vm) cols.splice(3, 0, { label: 'Méthode', render: (j) => K.t(j.method === 'personnalisation' ? 'personnalisation vSphere' : 'VMware Tools') + ' · ' + (j.windows ? 'Windows' : 'Linux') });
    if (K.can('admin')) cols.push({ label: '', cls: 'num', render: (j) => j.state === 'appliqué' && j.stamp ? K.btn('Revenir…', () => revenir(j, after), 'btn-sm', { 'aria-label': K.t('Revenir à l\'adresse d\'origine…'), title: K.t('Revenir à l\'adresse d\'origine…') }, 'undo-2') : null });
    return K.table(cols, rows, { compact: true, empty: 'Aucun changement d\'adresse.' });
  }

  K.reipVmBlock = function (uuid, after) {
    const box = h('div', {}, K.loading());
    K.get(API + '/reip/journal?vm=' + enc(uuid)).then((rows) => {
      if (!rows.length) { box.remove(); return; }
      K.clear(box).append(bloc(K.dsection('Changements d\'adresse', 'route', tableJournal(rows, after, { vm: true }))));
    }).catch(() => box.remove());
    return box;
  };

  K.pages.adresses = {
    title: 'Adresses à la reprise',
    async render(el) {
      const [regles, journal] = await Promise.all([K.get(API + '/reip/rules'), K.get(API + '/reip/journal')]);
      el.append(K.pageHead(null, 'Après une reprise de plan ou une bascule PCA, kastel change l\'adresse des VM dans l\'invité selon des règles par réseau, puis journalise chaque changement pour pouvoir revenir à l\'adresse d\'origine.',
        [K.can('admin') ? K.btn('Modifier les règles…', () => editRegles(regles), 'btn-primary', {}, 'pencil') : null],
        { stats: [[null, String(regles.length), 'règles'], [null, String(journal.filter((j) => j.state === 'appliqué').length), 'adresses changées'], [null, String(journal.filter((j) => j.state === 'échec').length), 'échecs']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'adresses'));
      el.append(K.card('Règles par réseau', h('div', {},
        K.table([{ label: 'Règle', key: 'name' }, { label: 'Réseau d\'origine → de reprise', render: (r) => h('span', { class: 'mono' }, r.source, ' ', K.icon('arrow-right', 'ico-sm'), ' ', r.target) },
          { label: 'Passerelle', render: (r) => r.gateway ? h('span', { class: 'mono' }, r.gateway) : '—' }, { label: 'DNS', render: (r) => r.dns.length ? h('span', { class: 'mono' }, r.dns.join(', ')) : '—' },
          { label: 'Limitée au réseau', render: (r) => r.network || K.t('tous') }, { label: 'Exemple', render: (r) => h('span', { class: 'muted' }, exemple(r.source, r.target)) }], regles,
        { compact: true, empty: 'Aucune règle : les VM reprises gardent leurs adresses (sauf adresse fixée dans un plan).' }),
        h('p', { class: 'muted' }, K.t('Linux : fichiers de configuration statiques (netplan, ifupdown, ifcfg, NetworkManager, systemd-networkd), une carte en DHCP n\'est pas touchée. Windows : carte de même adresse MAC. Compte invité : celui du SLA de la VM.'))),
      K.can('admin') ? [K.btn('Modifier', () => editRegles(regles), 'btn-sm', {}, 'pencil')] : null, 'route'));
      const filt = K.input({ type: 'search', 'aria-label': 'Filtrer par VM' });
      const zone = h('div');
      const draw = () => { const f = filt.value.trim().toLowerCase(); K.clear(zone).append(tableJournal(journal.filter((j) => !f || j.vm_name.toLowerCase().includes(f)), () => K.refresh())); };
      filt.addEventListener('input', draw); draw();
      el.append(K.card('Journal des changements', h('div', {}, h('div', { class: 'search', style: 'flex: none; max-width: 320px; margin-bottom: 12px' }, K.icon('search'), filt), zone), null, 'history'));
      K.autoRefresh(30000);
    }
  };

  /* Nom lisible d'une destination hors site (formulaire d'un niveau, cartes des niveaux). */
  K.offsiteTargetLabel = (t) => t.name + ' · ' + K.t(TYPE[t.kind][0]) + (t.immutable ? ' · ' + K.t('immuable') : '');
})();
