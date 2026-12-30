/* kastel — copie sur bandes LTO : page « Bandothèques » (onglet de l'entrée Dépôts), bloc des bandothèques de la page
   Infrastructure de sauvegarde, copies sur bande d'une VM (panneau Reprise) et restauration depuis la bande.
   Bandothèque iSCSI (portail, IQN de la cible, CHAP) ou attachée localement (changeur /dev/sgN, lecteurs /dev/nstN) ;
   taille de bloc, coffre, relecture après écriture, recyclage ; cartouches (emplacement, état, WORM, génération,
   classe GFS, remplissage, échéance) avec inventaire, relecture, analyse, envoi au coffre, nouvelle étiquette et
   catalogue des copies.
   API : /api/v1/tapes/… (server/kastel/bandes_api.py). Cible, secret CHAP, effacement d'une cartouche et restauration
   dans un dépôt : administrateur ré-authentifié. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const API = '/api/v1/tapes';
  const reauthVisible = () => K.me && (K.me.source === 'local' || K.me.source === 'ad');
  const reauthValue = (ra) => (K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim()) || null;
  const jour = (ts) => new Date(ts * 1000).toLocaleDateString(K.locale(), { timeZone: 'Europe/Paris' });
  const copier = async (txt) => {
    try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'warn'); }
  };
  const TAILLES = [[65536, '64 Kio'], [131072, '128 Kio'], [262144, '256 Kio'], [524288, '512 Kio'], [1048576, '1 Mio']];
  // état d'une cartouche (bandes.ETATS_CARTOUCHE) → [pastille, icône]
  const ETAT = { inconnue: ['off', 'circle-help'], vierge: ['info', 'circle-dot'], 'en service': ['ok', 'circle-check'], pleine: ['acc', 'circle-gauge'],
    'étrangère': ['warn', 'triangle-alert'], nettoyage: ['off', 'sparkles'], erreur: ['danger', 'circle-x'] };
  const CLASSE = { hebdo: 'hebdomadaire', mensuel: 'mensuelle', annuel: 'annuelle' };
  const etatPill = (st) => { const [k, i] = ETAT[st] || ['off', 'circle-minus']; return K.pill(st === 'nettoyage' ? 'cartouche de nettoyage' : st, k, i); };
  const gen = (g) => (g ? (g === 'M8' ? 'LTO-7 M8' : 'LTO-' + g) : '—');
  const classePill = (c) => (c ? K.pill(CLASSE[c] || c, c === 'annuel' ? 'acc' : c === 'mensuel' ? 'info' : 'off', 'calendar') : '—');

  /* Emplacement d'une cartouche : case, lecteur, porte d'import/export, en partance ou au coffre, absente. */
  function lieu(c) {
    switch (c.location) {
      case 'slot': return h('span', { class: 'kb-lieu' }, K.icon('square-stack', 'ico-sm'), K.t('case {n}', { n: c.slot }));
      case 'drive': return h('span', { class: 'kb-lieu' }, K.icon('disc', 'ico-sm'), K.t('lecteur {n}', { n: c.drive }));
      case 'ie': return h('span', { class: 'kb-lieu' }, K.icon('inbox', 'ico-sm'), K.t('porte d\'import/export'));
      case 'vers-coffre': return K.pill('à emporter au coffre', 'warn', 'lock');
      case 'coffre': return K.pill(K.t('au coffre {n}', { n: c.vault || '' }).trim(), 'acc', 'lock');
      default: return K.pill('absente', 'off', 'circle-minus');
    }
  }
  /* Remplissage : barre + octets écrits / capacité (capacité inconnue : octets seuls). */
  function remplissage(c) {
    if (!c.capacity) return c.bytes ? K.bytes(c.bytes) : '—';
    const p = K.pct(c.bytes, c.capacity);
    return h('span', { class: 'kb-fill', title: K.bytes(c.bytes) + ' / ' + K.bytes(c.capacity) }, K.bar(p, p >= 95 ? 'warn' : 'ok'), h('span', {}, p + ' %'));
  }
  /* Accès à la bandothèque, en une ligne. */
  const acces = (b) => {
    const p = b.params || {};
    return p.transport === 'iscsi' ? (p.portal || '') + ':' + (p.port || 3260) : K.t('attachée localement') + (p.changer ? ' · ' + p.changer : '');
  };
  /* État d'une bandothèque pour la liste : relecture en échec, jamais inventoriée, joignable. */
  function libPill(b) {
    if (b.copies && b.copies.verify_failed) return K.pill(K.t('{n} relecture(s) en échec', { n: b.copies.verify_failed }), 'danger', 'circle-x');
    if (b.probe && b.probe.ok === false) return K.pill('injoignable', 'danger');
    if (!b.probe || !b.probe.at) return K.pill('jamais inventoriée', 'off', 'clock');
    return K.pill('inventoriée', 'ok');
  }

  /* Nom iSCSI de l'appliance (initiateur), à autoriser dans la liste d'accès de la cible. */
  async function initiateur() {
    try { return (await K.get(API + '/initiator')).iqn; } catch (_) { return null; }
  }
  const iqnBox = (iqn) => h('div', { class: 'kc-key' }, h('code', { class: 'mono wrap' }, iqn), K.btn('Copier', () => copier(iqn), 'btn-sm btn-ghost', {}, 'copy'));

  /* ================================================================== formulaire d'une bandothèque */
  K.tapeLibraryEdit = async function (b, after) {
    const p = (b && b.params) || {};
    const iqn = await initiateur();
    let transport = p.transport || 'iscsi';
    const f = {
      name: K.input({ value: b ? b.name : '', maxlength: 63, spellcheck: 'false' }),
      portal: K.input({ value: p.portal || '', maxlength: 253, spellcheck: 'false' }),
      port: K.input({ type: 'number', min: 1, max: 65535, value: p.port || 3260, class: 'input input-num' }),
      target_iqn: K.input({ value: p.target_iqn || '', maxlength: 223, spellcheck: 'false' }),
      chap_user: K.input({ value: p.chap_user || '', maxlength: 64, spellcheck: 'false', autocomplete: 'off' }),
      chap_secret: K.input({ type: 'password', maxlength: 128, autocomplete: 'new-password' }),
      chap_in_user: K.input({ value: p.chap_in_user || '', maxlength: 64, spellcheck: 'false', autocomplete: 'off' }),
      chap_in_secret: K.input({ type: 'password', maxlength: 128, autocomplete: 'new-password' }),
      changer: K.input({ value: p.changer || '', maxlength: 20, spellcheck: 'false' }),
      vault_name: K.input({ value: p.vault_name || 'coffre', maxlength: 63 }),
    };
    const bs = K.select(TAILLES, p.block_size || 262144);
    const vault = K.radios('kb-vault', [['manuel', K.t('À la demande (bouton « Envoyer au coffre »)')], ['apres-ecriture', K.t('Après chaque copie : la cartouche écrite part dans la porte d\'import/export')]], p.vault || 'manuel');
    const verify = K.check('Relire chaque copie après l\'écriture', !!p.verify_after_write, {}, 'Compare les empreintes de la bande au catalogue. Double la durée d\'occupation du lecteur.');
    const recycle = K.check('Recycler les cartouches réinscriptibles dont toutes les copies sont échues', p.recycle !== false, {}, 'Jamais une cartouche WORM, jamais une cartouche dont une copie est encore conservée.');
    // lecteurs d'une bandothèque attachée localement
    const lecteurs = h('div', { class: 'kb-drives' });
    const rows = [];
    const addDrive = (d) => {
      d = d || {};
      const nst = K.input({ value: d.nst || '', maxlength: 20, spellcheck: 'false', 'aria-label': 'Lecteur (/dev/nstN)' });
      const sg = K.input({ value: d.sg || '', maxlength: 20, spellcheck: 'false', 'aria-label': 'Périphérique générique du lecteur (/dev/sgN)' });
      const row = h('div', { class: 'kb-drive' }, K.field('Lecteur (/dev/nstN)', nst), K.field('Générique (/dev/sgN)', sg, 'Facultatif.'),
        K.btn('Retirer', () => { row.remove(); rows.splice(rows.indexOf(r), 1); }, 'btn-sm btn-ghost', { 'aria-label': K.t('Retirer ce lecteur') }, 'trash-2'));
      const r = { row, get: () => ({ nst: nst.value.trim(), sg: sg.value.trim() || null }) };
      rows.push(r); lecteurs.append(row);
    };
    (p.drives && p.drives.length ? p.drives : [{}]).forEach(addDrive);
    const boxIscsi = h('div', { class: 'form' },
      iqn ? K.field('Nom iSCSI de cette appliance (initiateur)', iqnBox(iqn), 'À autoriser dans la liste d\'accès de la cible avant la première connexion.') : null,
      h('div', { class: 'form-grid' }, K.field('Portail iSCSI', f.portal, 'Nom ou adresse de la cible (ex. vtl.example.test).'), K.field('Port', f.port)),
      K.field('Nom de la cible (IQN)', f.target_iqn, 'Forme iqn.AAAA-MM.domaine:nom. Une bandothèque par cible : changeur et lecteurs sont relevés sur la cible.'),
      h('div', { class: 'form-grid' }, K.field('Compte CHAP', f.chap_user, 'Vide : sans authentification CHAP.'),
        K.field('Secret CHAP', f.chap_secret, b && b.secret_set ? 'Enregistré. Vide : inchangé ; à ressaisir si le portail, la cible ou le compte change.' : '12 à 128 caractères imprimables, sans espace.')),
      K.advanced('CHAP mutuel (conseillé)',
        h('p', { class: 'field-hint' }, K.t('La cible prouve aussi son identité à l\'appliance : une cible usurpée sur le réseau est refusée. Exige le compte CHAP ci-dessus ; secret différent dans les deux sens.')),
        h('div', { class: 'form-grid' }, K.field('Compte CHAP de la cible', f.chap_in_user, 'Vide : CHAP dans un seul sens.'),
          K.field('Secret CHAP de la cible', f.chap_in_secret, b && p.chap_in_user ? 'Enregistré. Vide : inchangé.' : '12 à 128 caractères imprimables, sans espace.'))));
    const boxLocal = h('div', { class: 'form' },
      K.field('Changeur (/dev/sgN)', f.changer, 'Périphérique générique du robot, relevé par lsscsi -g (ex. /dev/sg3).'),
      h('div', { class: 'label-upper' }, 'Lecteurs'), lecteurs, h('div', { class: 'btn-row' }, K.btn('Ajouter un lecteur', () => addDrive(), 'btn-sm', {}, 'plus')));
    const showT = () => { boxIscsi.hidden = transport !== 'iscsi'; boxLocal.hidden = transport !== 'local'; };
    const tr = K.choices([{ value: 'iscsi', icon: 'network', title: K.t('iSCSI'), text: K.t('bibliothèque réelle ou virtuelle sur le réseau'), tone: 'infra', disabled: !!b && transport !== 'iscsi' },
      { value: 'local', icon: 'cable', title: K.t('Attachée localement'), text: K.t('SAS ou Fibre Channel, périphériques vus par l\'appliance'), tone: 'infra', disabled: !!b && transport !== 'local' }],
    transport, (v) => { transport = v; showT(); });
    showT();
    const ra = K.reauthField();
    K.modal(b ? K.t('Bandothèque {n}', { n: b.name }) : 'Nouvelle bandothèque', h('div', { class: 'form' },
      K.field('Nom', f.name),
      h('div', { class: 'label-upper' }, 'Accès'), tr, b ? h('p', { class: 'field-hint' }, K.t('Le type d\'accès ne change plus après la création.')) : null,
      boxIscsi, boxLocal,
      h('div', { class: 'label-upper' }, 'Écriture'),
      h('div', { class: 'form-grid' }, K.field('Taille de bloc', bs, 'Gardée pour la vie des cartouches : la même à la lecture.')),
      verify.el, recycle.el,
      h('div', { class: 'label-upper' }, 'Coffre'), vault, K.field('Nom du coffre', f.vault_name, 'Lieu de garde hors site des cartouches (repris dans le catalogue).'),
      reauthVisible() ? h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: b ? 'Enregistrer' : 'Ajouter', kind: 'btn-primary', icon: 'save', action: async () => {
        const body = { name: f.name.value.trim(), block_size: +bs.value, vault: vault.val(), vault_name: f.vault_name.value.trim() || 'coffre',
          verify_after_write: verify.input.checked, recycle: recycle.input.checked, totp: reauthValue(ra) };
        if (!b) body.transport = transport;
        if (transport === 'iscsi') {
          Object.assign(body, { portal: f.portal.value.trim(), port: +f.port.value || 3260, target_iqn: f.target_iqn.value.trim(), chap_user: f.chap_user.value.trim() });
          if (f.chap_secret.value) body.chap_secret = f.chap_secret.value;
          body.chap_in_user = f.chap_in_user.value.trim();
          if (f.chap_in_secret.value) body.chap_in_secret = f.chap_in_secret.value;
        } else {
          Object.assign(body, { changer: f.changer.value.trim(), drives: rows.map((r) => r.get()).filter((d) => d.nst) });
        }
        if (b) await K.put(API + '/libraries/' + enc(b.id), body); else await K.post(API + '/libraries', body);
        K.toast(b ? 'Bandothèque enregistrée.' : 'Bandothèque ajoutée : lancer l\'inventaire pour relever ses cartouches.', 'ok');
        if (after) after(); else K.refresh();
      } }], { wide: true, icon: 'cassette-tape', tone: 'infra' });
  };

  function supprimer(b) {
    K.confirmDanger('Retirer la bandothèque', K.t('kastel oublie la bandothèque {n} et son catalogue de cartouches. Refusé tant qu\'un niveau de service l\'utilise ou que des copies y sont cataloguées. Les cartouches ne sont pas effacées.', { n: b.name }), b.name, async (_, totp) => {
      await K.api('DELETE', API + '/libraries/' + enc(b.id), { totp: totp || null });
      K.toast('Bandothèque retirée.', 'ok'); K.go('bandes');
    });
  }

  /* Session d'une action sur la bandothèque, suivie dans la fenêtre commune. */
  const suivre = (r, kind, after) => K.watchSession(r.session, K.t(K.KIND_LABEL[kind] || kind), { icon: K.KIND_ICON[kind] || 'cassette-tape', onDone: after });
  const inventaire = async (b, after) => suivre(await K.post(API + '/libraries/' + enc(b.id) + '/inventory'), 'bande-inventaire', after);

  /* ================================================================== catalogue des copies d'une cartouche */
  async function catalogue(b, c) {
    const rows = await K.get(API + '/libraries/' + enc(b.id) + '/files?barcode=' + enc(c.barcode));
    K.modal(K.t('Copies sur la cartouche {c}', { c: c.barcode }), h('div', {},
      h('div', { class: 'btn-row' }, etatPill(c.state), c.worm ? K.pill('WORM', 'acc', 'lock') : null, h('span', { class: 'muted' }, gen(c.generation)), lieu(c)),
      K.table([{ label: 'N°', cls: 'num', render: (x) => String(x.file_no) }, { label: 'VM', key: 'vm_name' }, { label: 'Classe', render: (x) => classePill(x.gfs) },
        { label: 'Écrite le', render: (x) => K.date(x.written) }, { label: 'Gardée jusqu\'au', render: (x) => jour(x.keep_until) },
        { label: 'Taille', render: (x) => K.bytes(x.bytes) }, { label: 'Fichiers', render: (x) => String(x.files) },
        { label: 'Relecture', render: (x) => x.verify_ok === null || x.verify_ok === undefined ? K.pill('non relue', 'off', false) : K.pill(K.ago(x.verified_at), x.verify_ok ? 'ok' : 'danger', x.verify_ok ? 'badge-check' : 'circle-x') },
        { label: 'État', render: (x) => K.pill(x.state, x.state === 'écrite' ? 'ok' : x.state === 'invalide' ? 'danger' : 'off', false) }],
      rows, { compact: true, empty: 'Aucune copie cataloguée sur cette cartouche.' })),
    [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'list', tone: 'infra' });
  }

  /* Nouvelle étiquette : efface la cartouche (réinscriptible, sans copie conservée) ; code-barres retapé, ré-authentification. */
  function etiqueter(b, c, after) {
    const inp = K.input({ autocomplete: 'off', spellcheck: 'false', class: 'input mono' });
    const ra = K.reauthField();
    K.modal(K.t('Nouvelle étiquette pour {c}', { c: c.barcode }), h('div', { class: 'form' },
      K.note(h('div', {}, h('strong', {}, K.t('Toutes les données de la cartouche sont effacées.')), h('div', {}, K.t('kastel écrit une nouvelle étiquette au début de la bande ; les copies cataloguées sur cette cartouche sont oubliées. Refusé pour une cartouche WORM ou qui porte une copie encore conservée.'))), 'danger'),
      K.field(h('span', {}, K.t('Saisir le code-barres'), ' ', h('code', {}, c.barcode), ' ', K.t('pour confirmer')), inp),
      reauthVisible() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Effacer et étiqueter', kind: 'btn-danger-fill', icon: 'tag', action: async () => {
        if (inp.value.trim() !== c.barcode) { K.toast('Le code-barres saisi ne correspond pas.', 'error'); return true; }
        suivre(await K.post(API + '/libraries/' + enc(b.id) + '/cartridges/' + enc(c.barcode) + '/label', { confirm: inp.value.trim(), totp: reauthValue(ra) }), 'bande-etiquette', after);
      } }], { icon: 'triangle-alert', tone: 'danger' });
  }

  /* Analyse : catalogue reconstruit depuis la bande, dont le contenu n'est pas fiable (administrateur ré-authentifié). */
  async function analyser(b, c, after) {
    const totp = await K.askTotp(K.t('Analyser {c}', { c: c.barcode }), 'Le catalogue de la cartouche est reconstruit en lisant la bande. Les copies trouvées sont contrôlées par le moteur avant toute restauration.');
    if (totp === null) return;
    suivre(await K.post(API + '/libraries/' + enc(b.id) + '/cartridges/' + enc(c.barcode) + '/scan', { totp: totp || null }), 'bande-analyse', after);
  }

  function versCoffre(b, codes, after) {
    K.modal('Envoyer au coffre', h('div', { class: 'form' },
      K.note(K.t('Le robot déplace {n} cartouche(s) dans la porte d\'import/export. Les retirer ensuite de la porte pour les emporter au coffre « {c} » : l\'inventaire suivant les note au coffre.', { n: codes.length, c: (b.params || {}).vault_name || 'coffre' }), 'info'),
      h('div', { class: 'kb-codes' }, codes.map((x) => h('code', {}, x)))), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Envoyer au coffre', kind: 'btn-primary', icon: 'lock', action: async () => {
        suivre(await K.post(API + '/libraries/' + enc(b.id) + '/vault', { barcodes: codes }), 'bande-coffre', after);
      } }], { icon: 'lock', tone: 'infra' });
  }

  /* ================================================================== vue des cartouches d'une bandothèque */
  const choisies = new Map();     // bandothèque → codes-barres cochés (gardés d'un rafraîchissement à l'autre)
  const FILTRES = [['all', 'Toutes', 'list', () => true], ['in', 'Dans la bibliothèque', 'square-stack', (c) => c.location === 'slot' || c.location === 'drive' || c.location === 'ie'],
    ['vault', 'Au coffre', 'lock', (c) => c.location === 'coffre' || c.location === 'vers-coffre'], ['worm', 'WORM', 'shield-check', (c) => c.worm],
    ['free', 'Libres', 'circle-dot', (c) => c.state === 'vierge' || c.state === 'inconnue'], ['bad', 'À voir', 'triangle-alert', (c) => c.state === 'erreur' || c.state === 'étrangère' || !!c.error]];

  async function vueCartouches(el, b) {
    const cs = await K.get(API + '/libraries/' + enc(b.id) + '/cartridges');
    const sel = choisies.get(b.id) || new Set();
    choisies.set(b.id, sel);
    for (const x of [...sel]) if (!cs.some((c) => c.barcode === x && c.location === 'slot')) sel.delete(x);
    let filtre = K.params().q.get('f') || 'all';
    const after = () => K.refresh();
    const n = (f) => cs.filter(f).length;
    el.append(K.tabs(K.REPO_TABS, 'bandes'));
    el.append(K.pageHead(K.t('Cartouches de {n}', { n: b.name }), 'Emplacement, état et contenu de chaque cartouche, relevés par l\'inventaire du robot et le catalogue de kastel.',
      [K.btn('Bandothèques', () => K.go('bandes?sel=' + enc('b:' + b.id)), 'btn-ghost', {}, 'chevron-left'),
        K.can('operator') ? K.btn('Inventaire', () => inventaire(b, after), 'btn-primary', {}, 'list-checks') : null],
      { crumbs: [b.name], icon: 'cassette-tape', stats: [[null, String(n((c) => c.location === 'slot' || c.location === 'drive')), K.t('dans la bibliothèque')], [null, String(n((c) => c.location === 'coffre')), K.t('au coffre')],
        [null, String(n((c) => c.worm)), 'WORM'], [null, String(n((c) => c.state === 'vierge' || c.state === 'inconnue')), K.t('libres')]] }));
    const btnCoffre = K.btn('', () => versCoffre(b, [...sel], () => { sel.clear(); after(); }), 'btn-primary', {}, 'lock');
    const tbl = h('div');
    const chips = h('div', { class: 'chips' });
    const majCoffre = () => {
      btnCoffre.disabled = !sel.size;
      K.clear(btnCoffre).append(K.icon('lock'), sel.size ? K.t('Envoyer au coffre ({n})', { n: sel.size }) : K.t('Envoyer au coffre'));
    };
    const draw = () => {
      K.clear(chips).append(...FILTRES.map(([k, lbl, ic, t]) => h('button', { type: 'button', class: 'chip' + (filtre === k ? ' on' : ''),
        onclick: () => { filtre = k; K.setQuery({ f: k === 'all' ? null : k }); draw(); } }, K.icon(ic), lbl, h('span', { class: 'n' }, String(n(t))))));
      const test = (FILTRES.find((x) => x[0] === filtre) || FILTRES[0])[3];
      const rows = cs.filter(test);
      const tous = rows.filter((c) => c.location === 'slot');
      const cocheTout = h('input', { type: 'checkbox', 'aria-label': K.t('Choisir toutes les cartouches rangées dans une case'), disabled: !tous.length || !K.can('operator'),
        checked: tous.length > 0 && tous.every((c) => sel.has(c.barcode)),
        onchange: (e) => { for (const c of tous) { if (e.target.checked) sel.add(c.barcode); else sel.delete(c.barcode); } draw(); } });
      const cols = [
        { label: cocheTout, cls: 'kb-sel', render: (c) => h('input', { type: 'checkbox', 'aria-label': K.t('Choisir {c}', { c: c.barcode }), checked: sel.has(c.barcode),
          disabled: c.location !== 'slot' || !K.can('operator'), title: c.location !== 'slot' ? K.t('Seule une cartouche rangée dans une case part au coffre.') : '',
          onchange: (e) => { if (e.target.checked) sel.add(c.barcode); else sel.delete(c.barcode); draw(); } }) },
        { label: 'Code-barres', render: (c) => h('span', { class: 'kb-code' }, K.icon('cassette-tape', 'ico-sm'), h('code', {}, c.barcode)) },
        { label: 'Emplacement', render: lieu },
        { label: 'État', render: (c) => h('span', { class: 'btn-row kb-etat' }, etatPill(c.state), c.error ? h('span', { class: 'muted', title: K.t(c.error) }, K.icon('info', 'ico-sm')) : null) },
        { label: 'Support', render: (c) => h('span', { class: 'kb-type' }, gen(c.generation), c.worm ? K.pill('WORM', 'acc', 'lock') : null) },
        { label: 'Classe GFS', render: (c) => classePill(c.pool) },
        { label: 'Remplissage', render: remplissage },
        { label: 'Copies', render: (c) => String(c.copies || 0) },
        { label: 'Échéance', render: (c) => c.expires ? jour(c.expires) : '—' },
        { label: 'Actions', cls: 'kb-act', render: (c) => h('span', { class: 'btn-row' },
          K.btn('', () => catalogue(b, c), 'btn-sm btn-ghost', { 'aria-label': K.t('Copies sur {c}', { c: c.barcode }), title: K.t('Catalogue des copies') }, 'list'),
          K.can('operator') ? K.btn('', async () => suivre(await K.post(API + '/libraries/' + enc(b.id) + '/cartridges/' + enc(c.barcode) + '/verify'), 'bande-verif', after),
            'btn-sm btn-ghost', { 'aria-label': K.t('Relire {c}', { c: c.barcode }), title: K.t('Relire les copies et comparer les empreintes'), disabled: !c.copies || c.location === 'coffre' || c.location === 'absente' }, 'badge-check') : null,
          K.can('admin') ? K.btn('', () => analyser(b, c, after),
            'btn-sm btn-ghost', { 'aria-label': K.t('Analyser {c}', { c: c.barcode }), title: K.t('Reconstruire le catalogue depuis la bande'), disabled: c.location === 'coffre' || c.location === 'absente' }, 'search') : null,
          K.can('admin') ? K.btn('', () => etiqueter(b, c, after), 'btn-sm btn-ghost', { 'aria-label': K.t('Nouvelle étiquette pour {c}', { c: c.barcode }),
            title: c.worm ? K.t('Cartouche WORM : jamais effacée') : K.t('Effacer et écrire une nouvelle étiquette'), disabled: !!c.worm || c.state === 'nettoyage' || c.location === 'coffre' || c.location === 'absente' }, 'tag') : null) }];
      K.clear(tbl).append(K.table(cols, rows, { empty: cs.length ? 'Aucune cartouche ne correspond au filtre.' : 'Aucune cartouche relevée : lancer l\'inventaire.' }));
      majCoffre();
    };
    el.append(h('section', { class: 'card' }, h('div', { class: 'card-body' },
      h('div', { class: 'toolbar' }, chips, h('div', { class: 'tb-spacer' }), K.can('operator') ? btnCoffre : null), tbl,
      h('p', { class: 'field-hint' }, K.t('Envoi au coffre : cartouches rangées dans une case seulement ; le robot les pose dans la porte d\'import/export.')))));
    draw();
  }

  /* ================================================================== page « Bandothèques » */
  function detailLib(b) {
    const p = b.params || {}, pr = b.probe || {}, c = b.cartridges || {}, f = b.copies || {};
    return h('div', {},
      K.summary([['Accès', p.transport === 'iscsi' ? K.t('iSCSI') : K.t('attachée localement')],
        p.transport === 'iscsi' ? ['Portail', h('span', { class: 'mono-sm' }, (p.portal || '') + ':' + (p.port || 3260))] : ['Changeur', h('span', { class: 'mono-sm' }, p.changer)],
        p.transport === 'iscsi' ? ['Cible', h('span', { class: 'mono-sm wrap' }, p.target_iqn)] : ['Lecteurs', h('span', { class: 'mono-sm' }, (p.drives || []).map((d) => d.nst).join(', '))],
        p.transport === 'iscsi' ? ['Compte CHAP', p.chap_user ? h('span', {}, document.createTextNode(p.chap_user), ' · ', K.t(b.secret_set ? 'secret enregistré' : 'secret absent')) : K.t('sans CHAP')] : null,
        p.transport === 'iscsi' ? ['CHAP mutuel', p.chap_in_user ? h('span', {}, document.createTextNode(p.chap_in_user), ' ', K.pill('la cible prouve son identité', 'ok', 'shield-check')) : K.pill('non', 'warn', false)] : null,
        ['Taille de bloc', (TAILLES.find((x) => x[0] === p.block_size) || [0, '—'])[1]],
        ['Relecture après écriture', K.t(p.verify_after_write ? 'oui' : 'non')], ['Recyclage', K.t(p.recycle !== false ? 'cartouches réinscriptibles échues' : 'non')],
        ['Coffre', h('span', {}, p.vault_name || 'coffre', ' · ', K.t(p.vault === 'apres-ecriture' ? 'envoi après chaque copie' : 'envoi à la demande'))]]),
      K.dsection('Robot', 'cassette-tape', K.summary([
        ['Dernier inventaire', pr.at ? K.date(pr.at) : K.t('jamais')], ['Lecteurs', pr.drives !== undefined ? String(pr.drives) : '—'],
        ['Cases', pr.slots !== undefined ? String(pr.slots) : '—'], ['Porte d\'import/export', pr.ie_slots !== undefined ? K.plural(pr.ie_slots, 'case') : '—'],
        pr.without_barcode ? ['Sans code-barres', K.pill(String(pr.without_barcode), 'warn')] : null])),
      K.dsection('Cartouches', 'square-stack', K.summary([
        ['Dans la bibliothèque', String(c.inside || 0)], ['Au coffre', String(c.vault || 0)], ['WORM', String(c.worm || 0)], ['Libres', String(c.free || 0)],
        ['Occupation', c.capacity ? h('span', {}, K.bar(K.pct(c.bytes, c.capacity)), K.bytes(c.bytes) + ' / ' + K.bytes(c.capacity)) : K.bytes(c.bytes || 0)]])),
      K.dsection('Copies', 'history', K.summary([['Copies cataloguées', String(f.total || 0)], ['Dernière copie', f.last ? K.date(f.last) : K.t('aucune')],
        ['Relectures en échec', f.verify_failed ? K.pill(String(f.verify_failed), 'danger') : '0']])));
  }

  K.pages.bandes = {
    title: 'Bandothèques',
    async render(el, q) {
      const [libs, iqn] = await Promise.all([K.get(API + '/libraries'), initiateur()]);
      const lid = q && q.get('lib');
      const b = lid && libs.find((x) => x.id === lid);
      if (b) { await vueCartouches(el, b); K.autoRefresh(30000); return; }
      const tot = (k, s) => libs.reduce((a, x) => a + ((x[k] || {})[s] || 0), 0);
      el.append(K.tabs(K.REPO_TABS, 'bandes'));
      el.append(K.pageHead(null, 'Copie des points sur bandes LTO selon la politique GFS des niveaux de service (hebdomadaire, mensuelle, annuelle), cartouches WORM et coffre hors site. Bibliothèque réelle ou virtuelle, en iSCSI ou attachée localement.',
        [K.can('admin') ? K.btn('Ajouter une bandothèque', () => K.tapeLibraryEdit(null), 'btn-primary', {}, 'plus') : null],
        { icon: 'cassette-tape', stats: [[null, String(libs.length), K.t('bandothèques')], [null, String(tot('cartridges', 'inside')), K.t('cartouches dans les bibliothèques')],
          [null, String(tot('cartridges', 'vault')), K.t('au coffre')], [null, String(tot('copies', 'total')), K.t('copies')]] }));
      if (iqn) el.append(K.card('Nom iSCSI de cette appliance', h('div', { class: 'form' }, iqnBox(iqn), h('p', { class: 'field-hint' }, K.t('À autoriser dans la liste d\'accès (ACL) de chaque cible iSCSI : la bandothèque refuse sinon la connexion.'))), null, 'fingerprint'));
      K.master(el, {
        search: libs.length > 5,
        groups: [{ key: 'b', title: 'Bandothèques', icon: 'cassette-tape', items: libs, id: (x) => x.id, cols: 3,
          empty: K.empty('cassette-tape', 'Aucune bandothèque', 'Déclarer une bibliothèque de bandes (iSCSI ou attachée localement), puis la choisir dans un niveau de service pour copier ses points sur bande.',
            K.can('admin') ? [K.btn('Ajouter une bandothèque', () => K.tapeLibraryEdit(null), 'btn-primary', {}, 'plus')] : null, true),
          row: (x) => ({ icon: 'cassette-tape', tone: 'infra', name: x.name, sub: acces(x),
            cols: [['Cartouches', String((x.cartridges || {}).inside || 0)], ['Au coffre', String((x.cartridges || {}).vault || 0)], ['Copies', String((x.copies || {}).total || 0)]],
            end: [libPill(x)] }) }],
        detail(x) {
          return { icon: 'cassette-tape', tone: 'infra', title: x.name, sub: acces(x), status: [libPill(x)], body: detailLib(x),
            actions: [K.btn('Cartouches', () => K.go('bandes?lib=' + enc(x.id)), 'btn-primary', {}, 'square-stack'),
              K.can('operator') ? K.btn('Inventaire', () => inventaire(x, () => K.refresh()), '', {}, 'list-checks') : null,
              K.can('admin') ? K.btn('Modifier', () => K.tapeLibraryEdit(x), '', {}, 'pencil') : null,
              K.can('admin') ? K.btn('Retirer', () => supprimer(x), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
      K.autoRefresh(30000);
    }
  };

  /* Bloc « Bandothèques » de la page Infrastructure de sauvegarde : liste courte et accès à la gestion. */
  K.tapeInfraCard = function () {
    const box = h('div', {}, K.loading());
    const card = K.card('Bandothèques', box, [K.btn('Gérer les bandothèques', () => K.go('bandes'), 'btn-sm', {}, 'cassette-tape'),
      K.can('admin') ? K.btn('Ajouter', () => K.tapeLibraryEdit(null), 'btn-sm btn-ghost', {}, 'plus') : null], 'cassette-tape');
    (async () => {
      let libs, iqn;
      try { [libs, iqn] = await Promise.all([K.get(API + '/libraries'), initiateur()]); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'warn')); return; }
      K.add(K.clear(box),
        K.table([{ label: 'Bandothèque', render: (x) => h('a', { href: '#/bandes?sel=' + enc('b:' + x.id), class: 'kb-code' }, K.icon('cassette-tape', 'ico-sm'), x.name) },
          { label: 'Accès', render: (x) => h('span', { class: 'mono-sm' }, acces(x)) }, { label: 'Cartouches', render: (x) => String((x.cartridges || {}).inside || 0) },
          { label: 'Au coffre', render: (x) => String((x.cartridges || {}).vault || 0) }, { label: 'Copies', render: (x) => String((x.copies || {}).total || 0) },
          { label: 'Dernière copie', render: (x) => (x.copies || {}).last ? K.ago(x.copies.last) : '—' }, { label: 'État', render: libPill }],
        libs, { compact: true, empty: 'Aucune bandothèque déclarée : la copie sur bande n\'est pas prévue.' }),
        iqn ? h('div', { class: 'kb-iqn' }, h('span', { class: 'muted' }, K.t('Nom iSCSI de cette appliance')), iqnBox(iqn)) : null);
    })();
    return card;
  };

  /* ================================================================== copies sur bande d'une VM (panneau Reprise) */
  function restaurer(c, repos, after) {
    const rep = K.select(repos.map((r) => [r.id, r.name + (r.mounted === false ? ' · ' + K.t('non monté') : '')]), (repos.find((r) => r.mounted !== false) || repos[0] || {}).id);
    const ra = K.reauthField();
    K.modal(K.t('Restaurer depuis la bande : {c}', { c: c.barcode }), h('div', { class: 'form' },
      K.note(K.t('Le point du {d} est relu sur la cartouche {c} (fichier {f}) et ramené dans le dépôt choisi, puis restaurable comme tout point. Le dépôt doit être celui d\'où vient la copie, ou un dépôt de même identité.', { d: K.date(c.written), c: c.barcode, f: c.file_no }), 'info'),
      K.field('Dépôt de destination', rep), reauthVisible() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer depuis la bande', kind: 'btn-primary', icon: 'rotate-ccw', action: async () => {
        if (!rep.value) { K.toast('Choisir le dépôt de destination.', 'error'); return true; }
        suivre(await K.post(API + '/copies/' + enc(c.id) + '/restore', { repository_id: rep.value, totp: reauthValue(ra) }), 'bande-restauration', after);
      } }], { icon: 'cassette-tape', tone: 'protect' });
  }

  K.tapeVmCopies = function (uuid, after) {
    const box = h('div', {}, K.loading());
    (async () => {
      let rows, repos = [];
      try { [rows, repos] = await Promise.all([K.get(API + '/copies?vm=' + enc(uuid)), K.can('admin') ? K.get('/api/v1/repositories') : []]); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); return; }
      const auCoffre = (c) => c.location === 'coffre' || c.location === 'vers-coffre';
      // panneau de détail étroit : une ligne par copie (date et classe, puis cartouche, garde et relecture), pas de tableau
      const relu = (c) => c.state === 'invalide' ? K.pill('invalide', 'danger') : c.verify_ok === null || c.verify_ok === undefined ? K.pill('non relue', 'off', false) : K.pill(K.ago(c.verified_at), c.verify_ok ? 'ok' : 'danger', c.verify_ok ? 'badge-check' : 'circle-x');
      const ligne = (c) => h('li', { class: 'kb-copy' },
        h('div', { class: 'kb-copy-main' },
          h('div', { class: 'kb-type' }, h('strong', {}, K.date(c.written)), classePill(c.gfs)),
          h('div', { class: 'kb-type kb-copy-sub' }, h('code', {}, c.barcode), c.worm ? K.pill('WORM', 'acc', 'lock') : null, auCoffre(c) ? K.pill('au coffre', 'acc', 'lock') : null,
            h('span', { class: 'muted' }, K.t('gardée jusqu\'au {d}', { d: jour(c.keep_until) })), relu(c))),
        K.can('admin') && c.state === 'écrite' ? K.btn(K.t('Restaurer…'), () => restaurer(c, repos, after), 'btn-sm btn-ghost', auCoffre(c) ? { disabled: true, title: K.t('Cartouche au coffre : la remettre dans la porte d\'import/export, puis lancer l\'inventaire.') } : { title: K.t('Restaurer depuis la bande…'), 'aria-label': K.t('Restaurer depuis la bande…') }, 'rotate-ccw') : null);
      K.add(K.clear(box), rows.length ? h('ul', { class: 'kb-copies' }, rows.map(ligne)) : h('p', { class: 'muted' }, K.t('Aucune copie sur bande pour cette VM.')),
        rows.some(auCoffre) && K.can('admin') ? h('p', { class: 'field-hint' }, K.t('Cartouche au coffre : la remettre dans la porte d\'import/export, puis lancer l\'inventaire.')) : null);
    })();
    return box;
  };
})();
