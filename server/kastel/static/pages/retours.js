/* kastel — retours de compatibilité (télémétrie anonyme, sur consentement) : fenêtre d'accord à la première ouverture
   par un administrateur (refuser et accepter du même poids, rien de pré-coché, « Plus tard » ne décide rien), onglet
   Administration › Réglages › Retours de compatibilité (accord modifiable, adresse du serveur de réception, aperçu
   exact du prochain envoi, envoi immédiat, export du rapport, journal local des envois, confidentialité).
   Aucun identifiant d'installation ; un résultat par requête (corps JSON compacts, un par ligne, affichés tels quels,
   jamais traduits), ordre et pauses tirés au hasard à l'envoi ; nombres par tranches ('1', '2-5', '6-20', '21+'). */
'use strict';
(function () {
  const { h } = K;
  const API = '/api/v1/feedback';

  K.FB_PLATFORM = { vsphere: 'VMware vSphere (ESXi)', 'proxmox-ve': 'Proxmox VE', 'hyper-v': 'Hyper-V', 'nfs-share': 'Partage NFS',
    'smb-share': 'Partage SMB', offsite: 'Copie hors site', unknown: 'Plateforme inconnue' };
  K.FB_GUEST = { 'windows-server': 'Windows Server', windows: 'Windows', debian: 'Debian', ubuntu: 'Ubuntu', rhel: 'Red Hat Enterprise Linux',
    rocky: 'Rocky Linux', almalinux: 'AlmaLinux', centos: 'CentOS', sles: 'SUSE Linux Enterprise Server', 'oracle-linux': 'Oracle Linux',
    freebsd: 'FreeBSD', fedora: 'Fedora', opensuse: 'openSUSE', archlinux: 'Arch Linux', alpine: 'Alpine Linux', gentoo: 'Gentoo',
    nixos: 'NixOS', solaris: 'Solaris', linux: 'Linux (autre)', other: 'Autre système' };
  /* Classe d'erreur d'un envoi (liste fermée du serveur). */
  K.FB_ERROR = { dns: 'nom introuvable (DNS)', tls: 'erreur TLS (certificat)', refused: 'connexion refusée', timeout: 'délai dépassé',
    network: 'réseau injoignable', protocol: 'réponse invalide (protocole)', 'address-refused': 'adresse refusée par kastel' };
  K.fbError = (c) => (!c ? null : /^http-\d{3}$/.test(c) ? 'HTTP ' + c.slice(5) : K.t(K.FB_ERROR[c] || c));
  K.FB_FUNCTION = { backup: 'Sauvegarde', 'backup-full': 'Sauvegarde complète', 'backup-incremental': 'Sauvegarde incrémentale', 'restore-vm': 'Restauration de VM',
    'restore-files': 'Restauration de fichiers', 'restore-test': 'Test de restaurabilité', 'share-backup': 'Sauvegarde de partage',
    'share-restore': 'Restauration de partage', 'share-verify': 'Vérification de partage', 'sql-log-backup': 'Sauvegarde des journaux SQL',
    'sql-restore': 'Restauration SQL', 'offsite-copy': 'Copie hors site', 'offsite-verify': 'Vérification de la copie hors site',
    'offsite-retrieve': 'Rapatriement de la copie hors site', replica: 'Réplique PCA', 'recovery-plan': 'Plan de reprise',
    'recovery-plan-test': 'Test de plan de reprise' };
  K.FB_CONSIST = { application: 'applicative', filesystem: 'système de fichiers', crash: 'brute (sans quiescence)' };

  /* Valeur brute (code, version, texte envoyé) : nœud texte, jamais passé au dictionnaire de traduction. */
  const brut = (v) => document.createTextNode(v === null || v === undefined ? '' : String(v));
  const code = (v) => (v === null || v === undefined || v === '' ? '—' : h('code', { class: 'fb-code' }, brut(v)));
  const libelle = (map, v) => (v === null || v === undefined || v === '' ? '—'
    : h('div', { class: 'fb-lbl' }, h('span', {}, map[v] || brut(v)), map[v] ? h('code', { class: 'fb-code fb-sub' }, brut(v)) : null));
  const avecVersion = (lbl, ver) => h('div', { class: 'fb-lbl' }, lbl, ver ? h('span', { class: 'fb-ver' }, brut(ver)) : null);
  const adresse = (url) => (url ? h('code', { class: 'fb-url' }, brut(url)) : h('span', { class: 'muted' }, K.t('pas encore définie')));

  /* État de l'accord : pastille + phrase. */
  K.fbState = function (s) {
    if (s.consent === 'pending') return K.pill('en attente de votre décision', 'warn', 'hourglass');
    if (s.consent === 'refused') return K.pill('désactivés', 'off', 'circle-slash');
    return s.sending ? K.pill('activés', 'ok', 'circle-check') : K.pill('acceptés, adresse non définie', 'warn', 'inbox');
  };

  /* Ce qui part et ce qui ne part jamais (fenêtre d'accord et page Confidentialité). */
  const QUOI = ['version de kastel', 'hyperviseur et sa version', 'version de vCenter', 'système invité et sa version',
    'fonction utilisée (sauvegarde, restauration, test…)', 'cohérence obtenue', 'résultat : réussi ou échec',
    'code d\'erreur normalisé', 'nombre d\'occurrences, par tranche (1, 2-5, 6-20, 21+)'];
  const JAMAIS = ['noms de VM ou d\'hôtes', 'adresses IP', 'comptes et mots de passe', 'chemins de fichiers', 'contenu des sauvegardes',
    'nom de domaine', 'aucun identifiant d\'installation', 'aucun numéro de build, aucune date précise'];
  /* Informations de l'article 13 du RGPD (revue de sécurité, constat S2-07) : fenêtre d'accord et Confidentialité. */
  const rgpd = (s) => [
    'Le serveur de réception voit l\'adresse IP de l\'appliance pendant l\'envoi ; le récepteur du projet ne la garde pas, ne garde que les compteurs, 13 mois au plus.',
    'Responsable et contact : indiqués avec l\'adresse par défaut du projet (pas encore fixée).',
    s.custom_url ? 'Les règles de conservation dépendent de ce serveur.' : null,
    !s.url && !s.default_url ? 'Rien ne partira tant qu\'aucune adresse n\'est saisie.' : null,
    'La combinaison de vos versions peut être rare : aucun identifiant n\'est envoyé, chaque résultat part à part et dans un ordre au hasard, mais un serveur pourrait parfois deviner que deux résultats viennent du même site.',
  ].filter(Boolean);
  const listes = () => h('div', { class: 'fb-lists' },
    h('div', { class: 'fb-list fb-yes' }, h('h4', {}, K.icon('check'), 'Envoyé'), h('ul', {}, QUOI.map((x) => h('li', {}, x)))),
    h('div', { class: 'fb-list fb-no' }, h('h4', {}, K.icon('x'), 'Jamais envoyé'), h('ul', {}, JAMAIS.map((x) => h('li', {}, x)))));

  /* ------------------------------------------------------------------ aperçu exact d'un corps (prochain envoi ou journal) */
  function tableau(payload) {
    const res = (payload && payload.results) || [];
    if (!res.length) return K.empty('inbox', 'Rien à envoyer pour l\'instant', 'Aucun résultat de sauvegarde, de restauration ou de test depuis le dernier envoi.', null, true);
    return K.table([
      { label: 'Plateforme', render: (r) => avecVersion(libelle(K.FB_PLATFORM, r.platform), r.platform_version) },
      { label: 'Gestionnaire', render: (r) => (r.manager_version ? avecVersion(h('span', {}, 'vCenter'), r.manager_version) : '—') },
      { label: 'Système invité', render: (r) => (r.guest_os ? avecVersion(libelle(K.FB_GUEST, r.guest_os), r.guest_os_version) : '—') },
      { label: 'Fonction', render: (r) => libelle(K.FB_FUNCTION, r.function) },
      { label: 'Cohérence', render: (r) => libelle(K.FB_CONSIST, r.consistency) },
      { label: 'Résultat', render: (r) => (r.result === 'success' ? K.pill('réussi', 'ok') : K.pill('échec', 'danger')) },
      { label: 'Code d\'erreur', render: (r) => code(r.error_code) },
      { label: 'Nombre (tranche)', cls: 'num', render: (r) => code(r.count) },
    ], res, { compact: true });
  }

  /* Corps envoyés (un JSON compact par ligne) → { format, format_version, kastel, results } pour le tableau. */
  K.fbParse = function (text) {
    const out = { results: [] };
    for (const l of String(text || '').split('\n')) {
      if (!l.trim()) continue;
      let o;
      try { o = JSON.parse(l); } catch (_) { continue; }
      if (!out.format && o.format) Object.assign(out, { format: o.format, format_version: o.format_version, kastel: o.kastel });
      if (Array.isArray(o.results)) out.results.push(...o.results);
      else if (o.result && typeof o.result === 'object') out.results.push(o.result);
      else if (o.platform) out.results.push(o);
    }
    return out.format || out.results.length ? out : null;
  };

  /* Fenêtre « ce qui sera envoyé » : lecture en tableau + texte exact (une requête par ligne, octet pour octet). */
  K.fbShowPayload = function (title, d, opts = {}) {
    const payload = d.payload || K.fbParse(d.text);
    const pre = h('pre', { class: 'pre fb-raw', tabindex: '0', 'aria-label': 'Texte exact envoyé' });
    // une requête par ligne : chaque ligne dans son bloc (séparées à l'œil) ; le texte du bloc reste exactement d.text
    for (const l of String(d.text || '').split(/(?<=\n)/)) if (l) pre.append(h('span', { class: 'fb-line' }, brut(l)));
    const entete = payload ? K.summary([
      ['Format', h('span', {}, code(payload.format), ' ', K.t('version {v}', { v: payload.format_version }))],
      ['Version de kastel', code(payload.kastel)],
    ]) : null;
    const info = h('div', { class: 'fb-meta' },
      h('span', {}, K.icon('globe'), K.t('Adresse : '), adresse(d.url)),
      h('span', {}, K.icon('file-json'), K.t('{n} octets au total', { n: d.bytes })),
      h('span', {}, K.icon('list'), K.t('{n} requête(s), un résultat chacune', { n: d.records })));
    const body = h('div', { class: 'form' }, info,
      opts.note || K.note(h('div', {}, h('p', { class: 'fb-p' }, h('strong', {}, K.t('Un résultat par requête : chaque ligne du texte exact est le corps d\'une requête, octet pour octet (JSON, UTF-8).')), ' ',
        K.t('Aucun identifiant d\'installation, aucun nom, aucune adresse IP n\'y figure.')),
      h('p', { class: 'fb-p' }, K.t('À l\'envoi, l\'ordre des lignes est tiré au hasard, avec une pause au hasard de 5 à 120 secondes entre deux requêtes.'))), 'info'),
      K.panes([['tableau', 'Lecture en tableau', h('div', { class: 'form' }, entete, tableau(payload)), 'list'],
        ['texte', 'Texte exact envoyé', pre, 'file-json']], opts.tab || 'tableau'));
    const boutons = [
      { label: 'Copier le texte', icon: 'copy', close: false, left: true, action: async () => {
        try { await navigator.clipboard.writeText(d.text || ''); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'warn'); }
        return true;
      } }];
    if (opts.export) boutons.push({ label: 'Exporter', icon: 'download', close: false, action: () => { K.fbExport(); return true; } });
    boutons.push({ label: 'Fermer', kind: 'btn-primary' });
    return K.modal(title, body, boutons, { wide: true, icon: 'eye', tone: 'system', trap: true });
  };

  K.fbPreview = async function (tab) {
    const d = await K.get(API + '/preview');
    return K.fbShowPayload('Ce qui sera envoyé', d, { export: true, tab });
  };

  /* Export du rapport (fichier JSON à joindre à un ticket, hors ligne) : téléchargement par le navigateur. */
  K.fbExport = function () {
    const a = h('a', { href: API + '/export', download: '' });
    document.body.append(a); a.click(); a.remove();
  };

  /* ------------------------------------------------------------------ fenêtre d'accord (première ouverture) */
  K.fbAsk = function (s) {
    const intro = h('p', { class: 'fb-intro', id: 'fb-intro' },
      K.t('kastel peut envoyer, environ une fois par jour, un résumé anonyme de ce qui a fonctionné ou échoué chez vous. Ces retours aident à corriger plus vite les incompatibilités (hyperviseur, système invité, fonction).'));
    const body = h('div', { class: 'form' }, intro,
      K.note(h('strong', {}, K.t('Rien n\'est envoyé tant que vous n\'avez pas accepté. Votre choix reste modifiable à tout moment dans Administration › Réglages › Retours de compatibilité.')), 'info'),
      listes(),
      h('div', { class: 'fb-where' }, K.icon('globe'), h('span', {}, K.t('Adresse de réception : ')), adresse(s.url || s.default_url)),
      h('ul', { class: 'fb-rgpd' }, rgpd(s).map((x) => h('li', {}, x))),
      h('div', { class: 'btn-row' }, K.btn('Voir ce qui sera envoyé', () => K.fbPreview(), 'btn-ghost', {}, 'eye'),
        h('a', { class: 'btn btn-ghost', href: '#/settings?t=retours' }, K.icon('shield-check'), 'Confidentialité')));
    const decide = (consent) => async () => {
      const r = await K.put(API, { consent });
      K.toast(consent === 'accepted' ? 'Retours de compatibilité activés. Merci.' : 'Aucun retour ne sera envoyé.', 'ok');
      if (K.cur === 'settings') K.refresh();
      return r;
    };
    const m = K.modal('Retours de compatibilité', body, [
      { label: 'Plus tard', kind: 'btn-link', left: true },
      { label: 'Je refuse', kind: 'btn-fb', icon: 'circle-slash', action: decide('refused') },
      { label: 'J\'accepte', kind: 'btn-fb', icon: 'circle-check', action: decide('accepted') },
    ], { icon: 'send', tone: 'system', trap: true, noFocus: true, describedby: 'fb-intro', cls: 'fb-ask' });
    return m;
  };

  /* Appelée par app.js une fois par ouverture de l'interface, administrateur seulement. API absente : rien. */
  K.fbFirstOpen = async function () {
    let s;
    try { s = await K.api('GET', API, undefined, { publique: true }); } catch (_) { return; }
    if (s && s.consent === 'pending' && !document.querySelector('.modal-back')) K.fbAsk(s);
  };

  /* ------------------------------------------------------------------ onglet Réglages › Retours de compatibilité */
  function carteEtat(s, redraw) {
    const choix = K.radios('fb-consent', [['accepted', K.t('Envoyer les retours de compatibilité')], ['refused', K.t('Ne rien envoyer')]],
      s.consent === 'pending' ? null : s.consent);
    choix.classList.add('fb-radios');
    choix.setAttribute('role', 'radiogroup');
    choix.setAttribute('aria-label', K.t('Retours de compatibilité'));
    choix.addEventListener('change', async () => {
      try {
        await K.put(API, { consent: choix.val() });
        K.toast(choix.val() === 'accepted' ? 'Retours de compatibilité activés.' : 'Retours de compatibilité désactivés : file locale vidée.', 'ok');
        redraw();
      } catch (e) { K.err(e); }
    });
    const quand = (ts) => (ts ? K.date(ts) : '—');
    // envoi en tâche de fond (réponse immédiate) : journal relu tout de suite, puis une fois plus tard
    const envoyer = K.btn('Envoyer maintenant', async () => {
      const r = await K.post(API + '/send');
      const msg = { started: 'Envoi lancé en tâche de fond : une requête par résultat, avec des pauses au hasard. Le journal se met à jour à la fin.',
        busy: 'Un envoi est déjà en cours.', nothing: 'Rien à envoyer.', 'no-url': 'Adresse de réception non définie : résultats gardés en file locale.',
        'not-accepted': 'Retours non acceptés : rien n\'est envoyé.' }[r.status];
      K.toast(msg || r.status, r.status === 'started' ? 'ok' : 'info', 8000);
      redraw();
      if (r.status === 'started') setTimeout(() => { if (K.cur === 'settings' && document.querySelector('.fb-page')) redraw(); }, 30000);
    }, '', { disabled: !s.sending, title: s.sending ? null : K.t('Possible une fois les retours acceptés et l\'adresse de réception définie') }, 'send');
    return K.card('Retours de compatibilité', h('div', { class: 'form' },
      h('div', { class: 'fb-state' }, h('span', { class: 'field-label' }, 'État'), K.fbState(s),
        s.decided_at ? h('span', { class: 'hint' }, K.t('décidé le {d}', { d: K.date(s.decided_at) })) : null),
      s.consent === 'pending' ? K.note(h('strong', {}, K.t('Aucune décision : rien n\'est envoyé tant que l\'une des deux options n\'est pas choisie.')), 'warn') : null,
      choix,
      s.consent === 'accepted' && !s.url ? K.note(K.t('Adresse de réception pas encore définie : les résultats sont gardés en file locale sur l\'appliance et partiront au premier envoi après le réglage de l\'adresse.'), 'warn') : null,
      K.summary([
        ['En file locale', K.t('{n} ligne(s) de résultats', { n: s.queued })],
        ['Prochain envoi', s.sending ? quand(s.next_send) : '—'],
        ['Dernier essai', quand(s.last_attempt)],
        ['Dernier envoi réussi', quand(s.last_success)],
        ['Journal local', K.t('{n} envoi(s)', { n: s.journal })],
      ]),
      h('div', { class: 'btn-row' }, K.btn('Voir ce qui sera envoyé', () => K.fbPreview(), 'btn-primary', {}, 'eye'),
        K.btn('Exporter', () => K.fbExport(), '', { title: K.t('Fichier JSON à joindre à un ticket, sans connexion') }, 'download'), envoyer)),
    null, 'send');
  }

  function carteAdresse(s, redraw) {
    const inp = K.input({ type: 'url', value: s.custom_url ? s.url : '', autocomplete: 'off', spellcheck: 'false', inputmode: 'url', 'aria-describedby': 'fb-url-hint' });
    const hint = h('span', { id: 'fb-url-hint' }, K.t('Adresse par défaut : '), adresse(s.default_url), '. ',
      K.t('Vide : adresse par défaut. https:// obligatoire, sans paramètres (?…), nom d\'hôte ou adresse IP écrite en entier (http:// seulement vers 127.0.0.1, localhost ou [::1] pour un essai local). Envoi direct, sans proxy. Changer d\'adresse vide la file locale.'));
    return K.card('Serveur de réception', h('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault();
      await K.put(API, { url: inp.value.trim() || null });
      K.toast('Adresse de réception enregistrée.', 'ok'); redraw();
    } },
    h('div', { class: 'fb-state' }, h('span', { class: 'field-label' }, 'Adresse utilisée'), adresse(s.url),
      s.custom_url ? K.pill('personnalisée', 'info', 'pencil') : K.pill('par défaut', 'off')),
    K.field('Adresse du serveur de réception', inp, hint),
    h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('save'), 'Enregistrer'),
      s.custom_url ? K.btn('Revenir à l\'adresse par défaut', async () => {
        await K.put(API, { url: null }); K.toast('Adresse par défaut rétablie.', 'ok'); redraw();
      }, 'btn-ghost', {}, 'rotate-ccw') : null)), null, 'globe');
  }

  function carteConfidentialite(s) {
    const bloc = (titre, icon, ...kids) => h('div', { class: 'fb-priv' }, h('h4', {}, K.icon(icon), titre), kids);
    return K.card('Confidentialité', h('div', { class: 'fb-privacy' },
      bloc('Quoi', 'list-checks', h('ul', {}, QUOI.map((x) => h('li', {}, x)))),
      bloc('Jamais', 'shield-off', h('ul', {}, JAMAIS.map((x) => h('li', {}, x)))),
      bloc('Où', 'globe', h('p', {}, K.t('Uniquement à l\'adresse affichée dans « Serveur de réception » : '), adresse(s.url), '. ', K.t('Envoi direct, sans proxy.'))),
      bloc('Qui voit quoi', 'eye', h('ul', {}, rgpd(s).map((x) => h('li', {}, x)))),
      bloc('Quand', 'calendar-clock', h('p', {}, K.t('Environ une fois par jour, seulement après votre accord : prochain envoi tiré au hasard entre 20 et 28 h après le précédent, nouvel essai 30 à 90 min après un échec. Une requête par résultat, dans un ordre au hasard, avec une pause au hasard de 5 à 120 s entre deux requêtes. Sans connexion : « Exporter » produit le même contenu à joindre à un ticket.'))),
      bloc('Combien de temps', 'hourglass', h('p', {}, K.t('Sur l\'appliance : la file locale est vidée au retrait de l\'accord et au changement d\'adresse ; le journal local des envois reste jusqu\'à ce que vous l\'effaciez.'))),
      bloc('Retrait', 'circle-slash', h('p', {}, h('strong', {}, K.t('Retrait à tout moment : « Ne rien envoyer » ci-dessus arrête tout envoi immédiatement.'))))), null, 'shield-check');
  }

  async function carteJournal(redraw) {
    const j = await K.get(API + '/journal');
    const entries = (j.entries || []).slice().sort((a, b) => b.ts - a.ts);
    const effacer = K.btn('Effacer le journal', () => {
      K.modal('Effacer le journal des envois', h('div', { class: 'form' },
        K.note(h('strong', {}, K.t('Les {n} entrée(s) du journal local, avec le contenu envoyé, seront supprimées. Les envois déjà reçus par le serveur ne sont pas concernés.', { n: entries.length })), 'warn')), [
        { label: 'Annuler', kind: 'btn-ghost' },
        { label: 'Effacer', kind: 'btn-danger-fill', icon: 'triangle-alert', action: async () => { await K.del(API + '/journal'); K.toast('Journal effacé.', 'ok'); redraw(); } },
      ], { icon: 'triangle-alert', tone: 'danger', trap: true });
    }, 'btn-danger', { disabled: !entries.length }, 'circle-x');
    return K.card('Journal local des envois', K.table([
      { label: 'Date', render: (e) => K.date(e.ts) },
      { label: 'Statut', render: (e) => ({ sent: K.pill('envoyé', 'ok'), partial: K.pill('partiel', 'warn'), stopped: K.pill('arrêté', 'off') }[e.status] || K.pill('échec', 'danger')) },
      { label: 'Erreur', render: (e) => (e.error ? h('span', {}, K.fbError(e.error), ' ', code(e.error)) : e.http && e.http >= 400 ? 'HTTP ' + e.http : '—') },
      { label: 'Adresse', render: (e) => adresse(e.url) },
      { label: 'Taille', render: (e) => K.t('{n} octets', { n: e.bytes }) },
      { label: 'Requêtes', cls: 'num', render: (e) => String(e.records) },
      { label: '', cls: 'act', render: (e) => !e.text ? null : K.btn('Contenu', () => K.fbShowPayload(K.t('Envoi du {d}', { d: K.date(e.ts) }), e, {
        note: K.note(K.t('Corps exacts de cet envoi (une requête par ligne), tels que gardés dans le journal local.'), 'info') }), 'btn-sm', { 'aria-label': K.t('Voir le contenu de l\'envoi du {d}', { d: K.date(e.ts) }) }, 'eye') },
    ], entries, { empty: 'Aucun envoi pour l\'instant.' }), [effacer], 'scroll-text');
  }

  K.fbSettings = async function (el) {
    const redraw = async () => {
      const box = h('div', { class: 'fb-page' });
      try {
        const s = await K.get(API);
        box.append(h('div', { class: 'fb-grid' }, h('div', { class: 'fb-col' }, carteEtat(s, redraw), carteAdresse(s, redraw)), carteConfidentialite(s)),
          await carteJournal(redraw));
      } catch (e) { box.append(K.note(K.t('Erreur : ') + (e.detail || e.message), 'danger')); }
      K.clear(el).append(box);
    };
    el.append(K.loading());
    await redraw();
  };
}());
