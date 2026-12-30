/* kastel — protection Active Directory (Protection › Reprise › Active Directory) : contrôleurs de domaine (contrôles,
   points utilisables pour l'AD, âge face à la durée de vie des tombstones, contrôles anti-retour USN), journal AD
   continu (forêts, état, points horaires chaînés, changements, alertes sensibles), restauration d'un objet à une heure
   précise (aperçu puis écriture LDAP, procédure autoritaire guidée), choix d'un point propre et comparaison de deux
   heures, reprise de forêt (plan, réglages, essais, test et reprise réelle).
   Onglets gardés dans l'adresse (#/ad?onglet=…&foret=…), onglets ARIA au clavier. Heures : saisies et affichées dans le
   fuseau du navigateur, envoyées en époque UTC (secondes). Les mots de passe ne sont jamais relus : le serveur ne
   renvoie que « password_set » ; celui du compte d'écriture n'est jamais enregistré. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const API = '/api/v1/ad';
  const ONGLETS = [['dcs', 'Contrôleurs de domaine', 'server'], ['journal', 'Journal continu', 'history'],
    ['restauration', 'Restauration', 'rotate-ccw'], ['point-propre', 'Point propre', 'target'], ['foret', 'Reprise de forêt', 'life-buoy']];
  const AGE = { ok: ['à jour', 'ok', 'circle-check'], alerte: ['alerte', 'warn', 'triangle-alert'], critique: ['critique', 'danger', 'triangle-alert'],
    'périmé': ['périmé', 'danger', 'circle-x'], aucun: ['aucun point', 'off', 'circle-minus'] };
  const CHECK = { usn: 'Retour arrière USN', netlogon: 'Netlogon', replication: 'Réplication', rodc: 'RODC', tombstone: 'Tombstones' };
  const FSMO = { PDCEmulator: ['PDC', 'Émulateur PDC'], RIDMaster: ['RID', 'Maître RID'], InfrastructureMaster: ['Infra', 'Maître d\'infrastructure'],
    SchemaMaster: ['Schéma', 'Maître de schéma'], DomainNamingMaster: ['Noms', 'Maître d\'attribution des noms de domaine'] };
  const REGLE = { 'groupe-admin': 'Groupe à privilèges', adminsdholder: 'AdminSDHolder', delegation: 'Délégation de droits', gpo: 'GPO modifiée',
    'gpo-liaison': 'Liaison de GPO', admincount: 'adminCount', sidhistory: 'sIDHistory', uac: 'Contrôle du compte', 'delegation-kerberos': 'Délégation Kerberos',
    approbation: 'Approbation', 'dc-supprime': 'DC supprimé' };
  // attributs à effet de sécurité direct : réécrits seulement s'ils sont cochés nommément (annuaire_journal.SUR_DEMANDE)
  const SECU = [['ntsecuritydescriptor', 'nTSecurityDescriptor', 'droits sur l\'objet (propriétaire, DACL)'],
    ['useraccountcontrol', 'userAccountControl', 'compte activé ou désactivé, délégation, pré-authentification'],
    ['primarygroupid', 'primaryGroupID', 'groupe principal du compte'],
    ['msds-keycredentiallink', 'msDS-KeyCredentialLink', 'clés d\'authentification sans mot de passe (shadow credentials)'],
    ['msds-allowedtoactonbehalfofotheridentity', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'délégation contrainte basée sur la ressource'],
    ['msds-allowedtodelegateto', 'msDS-AllowedToDelegateTo', 'délégation Kerberos contrainte'],
    ['serviceprincipalname', 'servicePrincipalName', 'noms de service (SPN) du compte'],
    ['altsecurityidentities', 'altSecurityIdentities', 'mappage de certificats vers le compte'],
    ['admincount', 'adminCount', 'marque des comptes protégés par AdminSDHolder'],
    ['scriptpath', 'scriptPath', 'script lancé à l\'ouverture de session'],
    ['gpcfilesyspath', 'gPCFileSysPath', 'chemin SYSVOL des fichiers de la GPO'],
    ['dsheuristics', 'dSHeuristics', 'comportements de toute la forêt'],
    ['msds-supportedencryptiontypes', 'msDS-SupportedEncryptionTypes', 'chiffrements Kerberos acceptés']];
  const DROITS = 'Replicating Directory Changes seul. Jamais « Replicating Directory Changes All » ni « Replicating Directory Changes In Filtered Set » (LAPS, BitLocker). DirSync ignore les ACL : les attributs confidentiels du schéma et les secrets connus ne sont jamais gardés par kastel.';
  const RESSAISIR = 'Serveurs, chiffrement, autorité ou compte modifiés : ressaisir le mot de passe du compte du journal.';
  const ISOLE = 'Les DC repris restent sur le réseau isolé : leur raccordement à la production est un geste de l\'administrateur, après validation.';

  const dtLocal = (ts) => { const d = new Date(ts * 1000); const p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
  const epoch = (v) => Math.floor(new Date(v).getTime() / 1000);
  const quand = (ts) => ts ? h('span', { class: 'ad-when' }, K.localDate(ts), h('span', { class: 'muted' }, ' · ', K.ago(ts))) : h('span', { class: 'muted' }, K.t('jamais'));
  const agePill = (st) => { const [l, k, i] = AGE[st] || [st, 'off']; return K.pill(l, k, i); };
  const checkPill = (c) => h('span', { title: K.t(c.message) }, K.pill(CHECK[c.id] || c.id, c.ok === true ? 'ok' : c.ok === false ? (c.blocking ? 'danger' : 'warn') : 'info'));
  const fsmoBadges = (l) => (l || []).map((r) => h('span', { class: 'badge', title: K.t((FSMO[r] || [r, r])[1]) }, (FSMO[r] || [r])[0]));
  // historique : ligne complète (avant / après) ou delta d'un gros groupe (valeurs retirées / ajoutées)
  const avant = (x, n) => x.delta ? h('span', {}, h('span', { class: 'muted' }, K.t('retirés') + ' '), vals(x.old, n)) : vals(x.old, n);
  const apres = (x, n) => x.delta ? h('span', {}, h('span', { class: 'muted' }, K.t('ajoutés') + ' '), vals(x.new, n)) : vals(x.new, n);
  const vals = (l, n = 3) => { l = l || []; if (!l.length) return h('span', { class: 'muted' }, K.t('(vide)')); return h('span', { class: 'ad-vals' }, l.slice(0, n).map((v) => h('code', {}, v)), l.length > n ? h('span', { class: 'muted' }, ' ' + K.t('+{n} autres', { n: l.length - n })) : null); };
  async function copier(txt) {
    try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { K.toast('Copie impossible : sélectionner le texte.', 'warn'); }
  }
  const commande = (txt) => h('div', { class: 'ad-cmd' }, h('code', { class: 'mono wrap' }, txt), K.btn('Copier', () => copier(txt), 'btn-sm btn-ghost', { 'aria-label': K.t('Copier la commande') }, 'copy'));
  const totpVal = (ra) => (K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim());
  const reauthOk = () => K.me && (K.me.source === 'local' || K.me.source === 'ad');

  /* Procédure de restauration autoritaire guidée : étapes numérotées, commandes copiables. */
  K.adProcedure = (steps) => h('ol', { class: 'ad-proc' }, (steps || []).map((s) => h('li', {},
    h('span', { class: 'ad-proc-n', 'aria-hidden': 'true' }, String(s.step)),
    h('div', { class: 'ad-proc-body' }, h('b', {}, s.title), s.text ? h('p', {}, s.text) : null, s.command ? commande(s.command) : null))));

  /* ================================================================== aide : pourquoi un DC n'est pas restauré « naïvement » */
  const aideDc = () => K.advanced('Pourquoi un contrôleur de domaine n\'est pas restauré « naïvement »', h('div', { class: 'ad-aide' },
    h('p', {}, h('strong', {}, K.t('Remettre en place l\'image d\'un DC sans précaution provoque un retour arrière USN : le DC croit avoir déjà répliqué des changements qu\'il a perdus, et l\'annuaire diverge en silence.'))),
    h('ul', {},
      h('li', {}, K.t('Un point n\'est dit « utilisable pour l\'AD » que si le writer NTDS a réussi pendant la quiescence (cohérence applicative) et si aucun contrôle bloquant n\'a échoué.')),
      h('li', {}, K.t('La VM restaurée est une nouvelle VM : nouveau VM-Generation ID, le DC renouvelle son invocationID et abandonne son pool RID (Windows Server 2012 et suivants, version matérielle vmx-09 au moins).')),
      h('li', {}, K.t('Un point plus vieux que la durée de vie des tombstones est refusé : il réintroduirait des objets fantômes (lingering objects).')),
      h('li', {}, K.t('Si le DC d\'origine est allumé, la VM restaurée ne démarre pas avec ses cartes réseau connectées : deux DC de même identité ne doivent jamais se voir.')),
      h('li', {}, K.t('Après le démarrage, kastel contrôle que l\'invocationID a changé, que « Dsa Not Writable » est absent et qu\'aucun événement 2095 n\'est apparu.')))));

  /* ================================================================== onglet Contrôleurs de domaine */
  function domaineCarte(d) {
    const [, kind] = AGE[d.state] || [null, 'off'];
    const tsl = d.tombstone_days || 60;
    const p = d.age_days === null || d.age_days === undefined ? 0 : Math.min(100, (d.age_days / tsl) * 100);
    const reste = d.age_days === null || d.age_days === undefined ? null : Math.max(0, tsl - d.age_days);
    const bar = h('div', { class: 'ad-age-bar', role: 'meter', 'aria-label': 'Âge du dernier point utilisable', 'aria-valuemin': 0, 'aria-valuemax': tsl, 'aria-valuenow': d.age_days || 0 },
      h('span', { class: 'ad-age-fill ad-k-' + kind, vars: { '--p': p + '%' } }),
      h('span', { class: 'ad-age-mark', title: 'Moitié de la durée de vie : alerte', vars: { '--p': '50%' } }),
      h('span', { class: 'ad-age-mark ad-age-crit', title: '7 jours avant la fin : critique', vars: { '--p': Math.max(0, ((tsl - 7) / tsl) * 100) + '%' } }));
    return h('div', { class: 'ad-dom ad-k-' + kind },
      h('div', { class: 'ad-dom-head' }, K.icon('network'), h('b', { class: 'ad-dom-name' }, d.domain), agePill(d.state)),
      bar,
      h('div', { class: 'ad-dom-txt' },
        d.last_usable ? [h('span', {}, K.t('Dernier point utilisable : {d}', { d: K.localDate(d.last_usable) })),
          h('span', {}, K.t('âge {a} j sur {t} j de durée de vie des tombstones', { a: K.num(d.age_days, 1), t: tsl })),
          d.state === 'périmé' ? h('strong', { class: 'txt-danger' }, K.t('Inutilisable : plus vieux que la durée de vie des tombstones.'))
            : h('span', { class: kind === 'ok' ? '' : 'txt-' + kind }, K.t('encore {r} j avant péremption', { r: K.num(reste, 1) }))]
          : h('strong', {}, K.t('Aucun point de DC utilisable pour l\'AD dans ce domaine.')),
        h('span', { class: 'muted' }, K.plural(d.dcs, 'contrôleur'))));
  }

  async function dcDetail(d) {
    let pts = [];
    try { pts = await K.get(API + '/dcs/' + enc(d.vm_uuid) + '/points'); } catch (e) { K.err(e); }
    const corps = h('div', { class: 'form' },
      K.summary([['Domaine', d.domain], ['Forêt', d.forest], ['Site', d.site], ['Système', d.os],
        ['Rôles', h('span', { class: 'ad-roles' }, d.rodc ? K.badge('RODC', 'danger') : null, d.gc ? K.badge('GC') : null, fsmoBadges(d.fsmo))],
        ['invocationID', d.invocation_id ? h('code', {}, d.invocation_id) : null], ['Plus haut USN', d.highest_usn === null || d.highest_usn === undefined ? null : String(d.highest_usn)],
        ['Durée de vie des tombstones', d.tombstone_days ? K.t('{d} jours', { d: d.tombstone_days }) : null],
        ['Durée de vie des objets supprimés', d.deleted_object_days ? K.t('{d} jours', { d: d.deleted_object_days }) : null],
        ['Corbeille AD', K.pill(d.recycle_bin ? 'activée' : 'désactivée', d.recycle_bin ? 'ok' : 'warn')],
        ['Netlogon', d.netlogon], ['Dernier contrôle', quand(d.last_check)], ['Découvert', quand(d.detected)],
        d.last_error ? ['Dernière erreur', h('span', { class: 'txt-danger' }, K.t(d.last_error))] : null]),
      h('div', { class: 'label-upper' }, 'Contrôles avant sauvegarde'),
      d.checks.length ? h('ul', { class: 'verif-steps ad-checks' }, d.checks.map((c) => h('li', { class: c.ok === true ? 'ok' : c.ok === false ? 'ko' : 'off' },
        K.icon(c.ok === true ? 'circle-check' : c.ok === false ? 'circle-x' : 'info'), h('span', {}, h('b', {}, CHECK[c.id] || c.id), ' — ', K.t(c.message)),
        c.blocking ? K.badge('bloquant', c.ok === false ? 'danger' : '') : h('span')))) : h('p', { class: 'muted' }, K.t('Aucun contrôle : inventaire à faire.')),
      h('div', { class: 'label-upper' }, 'Réplication entrante'),
      K.table([{ label: 'Partenaire', key: 'source' }, { label: 'Partition', render: (r) => h('code', {}, r.naming_context) },
        { label: 'Échecs', render: (r) => r.failures ? K.pill(String(r.failures), 'danger') : K.pill('0', 'ok') },
        { label: 'Dernier succès', render: (r) => quand(r.last_success) }], d.replication, { compact: true, empty: 'Aucun partenaire relevé.' }),
      h('div', { class: 'label-upper' }, 'Points du DC'),
      K.table([{ label: 'Point', render: (p) => h('code', {}, p.point_id) }, { label: 'Pris le', render: (p) => K.localDate(p.created) },
        { label: 'Pour l\'AD', render: (p) => h('div', {}, K.pill(p.usable ? 'utilisable' : 'non utilisable', p.usable ? 'ok' : 'danger'),
          p.reasons.length ? h('ul', { class: 'ad-reasons' }, p.reasons.map((r) => h('li', {}, K.t(r)))) : null) },
        { label: 'Âge', render: (p) => agePill(p.state) }, { label: 'Test', render: (p) => K.verifState(p.verified) }], pts, { compact: true, empty: 'Aucun point de ce DC.' }));
    K.modal(K.t('Contrôleur de domaine {n}', { n: d.name || d.vm_name }), corps, [
      K.can('operator') ? { label: 'Inventaire', kind: 'left', icon: 'refresh-cw', action: () => inventaire(d) } : null,
      K.can('admin') ? { label: 'Retirer de la liste', kind: 'btn-danger', left: true, icon: 'trash-2', action: () => { retirerDc(d); } } : null,
      { label: 'Fermer', kind: 'btn-ghost' }].filter(Boolean), { wide: true, icon: 'server', tone: 'protect' });
  }

  // VM rétrogradée ou reconnue à tort : elle sort de la liste, ses points redeviennent des images de VM ordinaires
  function retirerDc(d) {
    const nom = d.name || d.vm_name;
    K.confirmDanger(K.t('Retirer {n} des contrôleurs de domaine', { n: nom }),
      h('div', {}, h('strong', {}, K.t('Ses points perdent leur état « utilisable pour l\'AD » et ne comptent plus dans l\'âge du domaine ni dans le plan de reprise de forêt.')),
        ' ', K.t('Seulement pour une VM rétrogradée ou reconnue à tort ; un DC encore en service sera détecté de nouveau à sa prochaine sauvegarde.')),
      nom, async (confirm, totp) => {
        await K.api('DELETE', API + '/dcs/' + enc(d.vm_uuid), { confirm, totp: totp || null });
        K.toast(K.t('{n} retiré de la liste des contrôleurs de domaine.', { n: nom }), 'ok');
        K.refresh();
      });
  }

  async function inventaire(d) {
    const r = await K.post(API + '/dcs/' + enc(d.vm_uuid) + '/inventory');
    K.watchSession(r.session, K.t('Inventaire AD de {n}', { n: d.name || d.vm_name }), { icon: 'server', onDone: () => K.refresh() });
  }

  async function ongletDcs(box, ctx) {
    const { dcs, domains } = ctx.dc;
    const nom = Object.fromEntries(dcs.map((d) => [d.vm_uuid, d.name || d.vm_name]));
    let checks = [];
    try { checks = await K.get(API + '/restore-checks'); } catch (e) { K.err(e); }
    K.add(box, aideDc(),
      K.card('Âge du dernier point utilisable, par domaine', domains.length ? h('div', { class: 'ad-doms' }, domains.map(domaineCarte))
        : K.empty('network', 'Aucun domaine inventorié', 'Un DC est reconnu à sa première sauvegarde (writer NTDS dans le snapshot) ; son inventaire demande un identifiant invité avec l\'usage « Contrôleur de domaine ».', [h('a', { class: 'btn', href: '#/comptes-invites' }, 'Comptes invités')], true), null, 'calendar-clock'),
      K.card('Contrôleurs de domaine', K.table([
        { label: 'Nom', render: (d) => h('div', { class: 'ad-dc-name' }, h('b', {}, d.name || d.vm_name), d.vm_name && d.vm_name !== d.name ? h('div', { class: 'muted' }, K.t('VM {v}', { v: d.vm_name })) : null, d.site ? h('div', { class: 'muted' }, K.t('site {s}', { s: d.site })) : null) },
        { label: 'Domaine', render: (d) => d.domain || h('span', { class: 'muted' }, K.t('inventaire à faire')) },
        { label: 'Rôles', render: (d) => h('span', { class: 'ad-roles' }, d.rodc ? K.badge('RODC', 'danger') : null, d.gc ? K.badge('GC') : null, fsmoBadges(d.fsmo)) },
        { label: 'Contrôles', render: (d) => d.checks.length ? h('span', { class: 'ad-checkpills' }, d.checks.map(checkPill)) : (d.last_error ? h('span', { class: 'txt-danger' }, K.t(d.last_error)) : K.pill('inventaire à faire', 'pending')) },
        { label: 'Dernier point', render: (d) => d.last_point ? h('div', {}, K.pill(d.last_point.usable ? 'utilisable pour l\'AD' : 'image de VM seulement', d.last_point.usable ? 'ok' : 'warn'),
          h('div', { class: 'muted' }, K.localDate(d.last_point.created)),
          d.last_point.reasons.length ? h('ul', { class: 'ad-reasons' }, d.last_point.reasons.slice(0, 3).map((r) => h('li', {}, K.t(r)))) : null) : h('span', { class: 'muted' }, K.t('aucun point')) },
        { label: 'Dernier utilisable', render: (d) => d.last_usable ? quand(d.last_usable.created) : K.pill('aucun', 'off') },
        { label: '', cls: 'actions', render: (d) => h('div', { class: 'btn-row' },
          K.btn('Détail', () => dcDetail(d), 'btn-sm', {}, 'eye'),
          K.can('operator') ? K.btn('Inventaire', () => inventaire(d), 'btn-sm', { title: K.t('Relire l\'inventaire et les contrôles AD par les VMware Tools') }, 'refresh-cw') : null) },
      ], dcs, { empty: 'Aucun contrôleur de domaine reconnu.' }), null, 'server'),
      K.card('Contrôles anti-retour USN après restauration', h('div', {},
        h('p', { class: 'muted' }, K.t('Après la restauration d\'un DC démarré : invocationID renouvelé, « Dsa Not Writable » absent, aucun événement 2095.')),
        K.table([{ label: 'Heure', render: (c) => K.localDate(c.at) }, { label: 'DC', render: (c) => nom[c.vm_uuid] || h('code', {}, c.vm_uuid) },
          { label: 'Point', render: (c) => h('code', {}, c.point_id) }, { label: 'Résultat', render: (c) => K.pill(c.ok ? 'réussi' : 'échec', c.ok ? 'ok' : 'danger') },
          { label: 'invocationID', render: (c) => h('span', { class: 'mono-sm' }, (c.detail.invocation_before || '—') + ' → ' + (c.detail.invocation_after || '—')) },
          { label: 'Détail', render: (c) => c.ok ? h('span', { class: 'muted' }, K.t('invocationID renouvelé')) : h('ul', { class: 'ad-reasons' }, (c.detail.problems || []).map((p) => h('li', {}, h('strong', {}, K.t(p))))) }],
        checks, { empty: 'Aucun DC restauré pour l\'instant.' })), null, 'shield-check'));
  }

  /* ================================================================== forêts : formulaire, suppression */
  function editForet(f, apres) {
    const c = Object.assign({ servers: [], starttls: false, verify_tls: true, ca_pem: '', bind_user: '', partitions: [], poll_minutes: 5, retention_days: 180,
      metadata: true, security_stream: true, sensitive_groups: [], enabled: true }, (f && f.config) || {});
    const name = K.input({ value: f ? f.name : '', maxlength: 253, autocomplete: 'off', spellcheck: 'false', placeholder: 'exemple.lan', disabled: !!f });
    const servers = h('textarea', { class: 'input', rows: 3, spellcheck: 'false', placeholder: 'ldaps://dc01.exemple.lan:636' }); servers.value = c.servers.join('\n');
    const starttls = K.check('StartTLS', c.starttls, {}, 'pour un serveur ldap:// (port 389) ; ldaps:// est déjà chiffré');
    const ca = h('textarea', { class: 'input mono-sm', rows: 4, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' }); ca.value = c.ca_pem || '';
    const ra = K.reauthField();   // déclarer / modifier une forêt : ré-authentification (comme la restauration)
    const user = K.input({ value: c.bind_user, maxlength: 500, autocomplete: 'off', spellcheck: 'false', placeholder: 'svc-kastel-journal@exemple.lan' });
    const pw = K.input({ type: 'password', maxlength: 500, autocomplete: 'new-password', placeholder: f ? K.t('laisser vide pour ne pas changer') : '' });
    const parts = h('textarea', { class: 'input', rows: 3, spellcheck: 'false', placeholder: 'DC=exemple,DC=lan' }); parts.value = c.partitions.join('\n');
    const poll = K.input({ type: 'number', min: 1, max: 60, value: c.poll_minutes, class: 'input input-num' });
    const ret = K.input({ type: 'number', min: 7, max: 3650, value: c.retention_days, class: 'input input-num' });
    const meta = K.check('Heure exacte de chaque changement', c.metadata, {}, 'relue dans msDS-ReplAttributeMetaData ; sinon l\'heure de la lecture');
    const secu = K.check('Suivre les droits des objets', c.security_stream, {}, 'second flux qui relit propriétaire, groupe et DACL (nTSecurityDescriptor)');
    const actif = K.check('Journal actif', c.enabled, {}, 'décoché : plus aucune lecture, le journal reste consultable');
    const grp = h('textarea', { class: 'input', rows: 3, spellcheck: 'false', placeholder: 'CN=Admins-Paie,OU=Groupes,DC=exemple,DC=lan' }); grp.value = c.sensitive_groups.join('\n');
    const panes = K.panes([
      ['connexion', 'Connexion', [
        K.field('Nom de la forêt', name, f ? 'Nom DNS du domaine racine (non modifiable).' : 'Nom DNS du domaine racine.'),
        K.field('Contrôleurs de domaine', servers, 'Un par ligne, ldaps://nom:636 (ou ldap:// avec StartTLS) ; le premier qui répond est lu.'),
        starttls.el,
        K.note('Le certificat du serveur est toujours vérifié (nom et autorité).', 'info'),
        K.field('Autorité de certification (PEM, facultatif)', ca, 'Pour une PKI interne. Vide : autorités du système de l\'appliance.')], 'network'],
      ['compte', 'Compte du journal', [
        K.note(h('strong', {}, K.t(DROITS)), 'warn'),
        h('div', { class: 'form-grid' }, K.field('Compte (UPN ou DN)', user),
          K.field('Mot de passe', pw, f ? (f.password_set ? 'Écriture seule : jamais réaffiché. Laisser vide pour ne pas changer.' : 'Aucun mot de passe enregistré.') : 'Écriture seule : chiffré, jamais réaffiché.')),
        f ? K.note(h('strong', {}, K.t(RESSAISIR)), 'warn') : null], 'key-round'],
      ['lecture', 'Lecture', [
        K.field('Partitions suivies', parts, 'DN de racine de partition, un par ligne. Vide : découverte automatique (domaines, configuration, DNS).'),
        h('div', { class: 'form-grid' }, K.field('Fréquence de lecture (minutes)', poll, 'De 1 à 60 : c\'est la résolution de la restauration.'),
          K.field('Rétention (jours)', ret, 'De 7 à 3 650.')),
        meta.el, secu.el, actif.el], 'history'],
      ['alertes', 'Alertes sensibles', [
        K.note('Toujours suivis : Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, DnsAdmins, AdminSDHolder, GPO et leurs liaisons, délégations, sIDHistory, approbations.', 'info'),
        K.field('Groupes sensibles en plus', grp, 'DN d\'un groupe par ligne (50 au plus).')], 'shield-alert']]);
    K.modal(f ? K.t('Modifier la forêt {n}', { n: f.name }) : 'Déclarer une forêt', h('div', {}, panes, reauthOk() ? h('div', { class: 'ad-reauth' }, ra.field) : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: f ? 'Enregistrer' : 'Déclarer', kind: 'btn-primary', icon: 'save', action: async () => {
        if (!f && !pw.value) { K.toast('Saisir le mot de passe du compte du journal.', 'error'); panes.show('compte'); return true; }
        // une valeur par ligne (un DN contient des virgules : K.lines ne convient pas)
        const lignes = (t) => t.value.split('\n').map((x) => x.trim()).filter(Boolean);
        const b = { servers: lignes(servers), starttls: starttls.input.checked, verify_tls: true, ca_pem: ca.value.trim(), bind_user: user.value.trim(),
          partitions: lignes(parts), poll_minutes: +poll.value, retention_days: +ret.value, metadata: meta.input.checked, security_stream: secu.input.checked,
          enabled: actif.input.checked, sensitive_groups: lignes(grp), totp: reauthOk() ? totpVal(ra) : null };
        if (pw.value) b.password = pw.value;   // écriture seule : absent = mot de passe inchangé
        // serveurs, chiffrement ou compte changés : le serveur exige le mot de passe (sinon il partirait vers une autre cible)
        const sensible = f && (JSON.stringify(b.servers) !== JSON.stringify(c.servers) || b.starttls !== !!c.starttls || b.ca_pem !== (c.ca_pem || '').trim() || b.bind_user !== c.bind_user);
        if (sensible && !pw.value) { K.toast(RESSAISIR, 'error'); panes.show('compte'); pw.focus(); return true; }
        if (reauthOk() && !b.totp) { K.toast('Saisir la ré-authentification.', 'error'); ra.inp.focus(); return true; }
        let r;
        if (f) r = await K.put(API + '/forests/' + enc(f.id), b);
        else { b.name = name.value.trim(); r = await K.post(API + '/forests', b); }
        pw.value = ''; ra.inp.value = '';
        K.toast(f ? 'Forêt enregistrée.' : 'Forêt déclarée : première lecture complète au prochain passage.', 'ok');
        if (apres) apres(r);
      } }], { wide: true, icon: 'history', tone: 'protect' });
  }

  function supprimerForet(f) {
    K.confirmDanger('Supprimer la forêt du journal', h('div', {},
      h('strong', {}, K.t('Tout le journal de {n} est effacé : changements, points horaires, alertes sensibles et mot de passe du compte du journal.', { n: f.name })), ' ',
      K.t('Les objets de cette forêt ne pourront plus être restaurés à une heure précise. L\'annuaire lui-même n\'est pas touché.')),
    f.name, async (confirm, totp) => {
      await K.api('DELETE', API + '/forests/' + enc(f.id), { confirm, totp: totp || null });
      K.toast('Forêt supprimée du journal.', 'ok');
      K.setQuery({ foret: null }); K.refresh();
    });
  }

  async function testerForet(f) {
    const r = await K.post(API + '/forests/' + enc(f.id) + '/test');
    K.modal(K.t('Test de {n}', { n: f.name }), h('div', { class: 'form' }, K.note(K.t('Connexion réussie : compte du journal accepté par {d} en {ms} ms.', { d: r.dc || '—', ms: r.ms }), 'ok'),
      h('div', { class: 'label-upper' }, 'Partitions lues'), h('ul', { class: 'ad-list' }, (r.partitions || []).map((p) => h('li', {}, h('code', {}, p))))),
    [{ label: 'Fermer', kind: 'btn-ghost' }], { icon: 'badge-check', tone: 'protect' });
  }

  /* ================================================================== onglet Journal continu */
  const PAGE_SENS = 200;   // alertes sensibles lues par pages (GET /sensitive : limit ≤ 1000, offset)
  async function ongletJournal(box, ctx) {
    const f = ctx.foret;
    const base = API + '/forests/' + enc(f.id);
    const [marks, integ, changes, sens] = await Promise.all([K.get(base + '/marks'), K.get(base + '/integrity'),
      K.can('operator') ? K.get(base + '/changes?limit=200') : Promise.resolve(null), K.get(base + '/sensitive?limit=' + PAGE_SENS)]);
    const c = f.config;
    const etat = f.last_error ? K.pill('lecture en échec', 'danger') : !c.enabled ? K.pill('désactivé', 'off') : f.running ? K.pill('lecture en cours', 'info', 'activity')
      : f.baseline ? K.pill('à jour', 'ok') : K.pill('première lecture en cours', 'pending');
    const acts = h('div', { class: 'btn-row' },
      K.can('operator') ? K.btn('Lire maintenant', async () => { await K.post(base + '/sync'); K.toast('Lecture lancée.', 'ok'); setTimeout(() => ctx.redraw(), 1500); }, 'btn-sm', {}, 'refresh-cw') : null,
      K.can('admin') ? K.btn('Tester la connexion', () => testerForet(f), 'btn-sm', {}, 'badge-check') : null,
      K.can('admin') ? K.btn('Modifier', () => editForet(f, () => K.refresh()), 'btn-sm', {}, 'pencil') : null,
      K.can('admin') ? K.btn(null, () => supprimerForet(f), 'btn-sm btn-danger btn-icon', { 'aria-label': K.t('Supprimer {n}', { n: f.name }), title: K.t('Supprimer {n}', { n: f.name }) }, 'trash-2') : null);
    const sensNonVus = sens.filter((s) => s.level === 'error').length;
    K.add(box, K.note(h('strong', {}, K.t(DROITS)), 'warn'),
      h('div', { class: 'ad-grid2' },
        K.card(h('span', {}, K.t('Forêt'), h('small', {}, f.name)), h('div', {}, h('div', { class: 'ad-forest-head' }, etat, f.password_set ? null : K.pill('sans mot de passe', 'danger'), h('div', { class: 'tb-spacer' }), acts),
          K.summary([['Contrôleurs', h('span', { class: 'ad-vals' }, c.servers.map((s) => h('code', {}, s)))], ['DC lu', f.dc_host],
            ['Dernière lecture', quand(f.last_sync)], ['Dernière lecture réussie', quand(f.last_ok)],
            f.last_error ? ['Erreur', h('strong', { class: 'txt-danger' }, K.t(f.last_error))] : null,
            ['Début du journal', f.baseline ? K.localDate(f.baseline) : K.t('première lecture complète en cours')],
            ['Changements relevés', String(f.changes)], ['Compte du journal', c.bind_user ? h('code', {}, c.bind_user) : '—'],
            ['Fréquence', K.t('toutes les {m} min', { m: c.poll_minutes })], ['Rétention', K.t('{d} jours', { d: c.retention_days })],
            ['Transport', c.servers.some((s) => s.startsWith('ldap://')) ? 'StartTLS' : 'LDAPS'],
            ['Certificat', c.verify_tls ? K.pill('vérifié', 'ok') : h('strong', {}, K.pill('non vérifié', 'danger'))]])), null, 'history'),
        K.card('Intégrité du journal', h('div', {},
          integ.ok ? K.note(h('div', {}, h('strong', {}, K.t('Chaîne intacte')), ' — ', K.t('{n} points horaires recalculés : aucune ligne modifiée ni retirée après coup.', { n: integ.marks })), 'ok')
            : K.note(h('div', {}, h('strong', {}, K.t('Chaîne rompue au point de {h} : {r}.', { h: K.localDate(integ.broken_at), r: K.t(integ.reason) })), ' ',
              K.t('Le journal a été modifié en dehors de kastel : ne pas s\'y fier pour une restauration sans contrôle.')), 'danger'),
          h('p', { class: 'muted' }, K.t('Chaque heure, kastel pose un point qui chaîne par SHA-256 les lignes chiffrées depuis le point précédent.')),
          K.summary([['Points horaires vérifiés', integ.ok ? String(integ.marks) : '—'], ['Dernier point horaire', marks[0] ? K.localDate(marks[0].at) : null],
            integ.last_hash ? ['Dernière empreinte', h('code', { class: 'mono-sm', title: integ.last_hash }, integ.last_hash.slice(0, 16) + '…')] : null,
            integ.unsealed !== undefined ? ['Lignes pas encore scellées', h('span', {}, String(integ.unsealed), ' ', h('span', { class: 'muted' }, K.t('(scellées au prochain point horaire)')))] : null,
            integ.checked ? ['Contrôle de la chaîne', h('span', {}, quand(integ.checked), ' ', h('span', { class: 'muted' }, K.t('(refait au plus toutes les 10 min)')))] : null,
            ['Alertes sensibles', sens.length ? K.pill(String(sens.length) + (sens.length === PAGE_SENS ? '+' : ''), sensNonVus ? 'danger' : 'warn') : K.pill('0', 'ok')]])), null, 'shield-check')));
    let plus = sens.length === PAGE_SENS;
    const zoneSens = h('div');
    const drawSens = () => K.add(K.clear(zoneSens), K.table([{ label: 'Heure', render: (s) => K.localDate(s.at) }, { label: 'Niveau', render: (s) => K.levelPill(s.level) },
      { label: 'Règle', render: (s) => REGLE[s.rule] || s.rule }, { label: 'Détail', render: (s) => s.detail ? h('div', {}, h('b', {}, K.t(s.detail)), s.dn && !s.detail.includes(s.dn) ? h('div', { class: 'muted mono-sm' }, s.dn) : null) : h('span', { class: 'muted' }, K.t('détail : opérateur seulement')) },
      { label: 'Qui ?', render: (s) => s.who ? h('span', {}, K.icon('user', 'ico-sm'), ' ', K.t(s.who)) : (K.can('operator') ? K.btn('Qui ?', async () => {
        const r = await K.post(base + '/sensitive/' + enc(s.id) + '/who');
        K.watchSession(r.session, K.t('Auteur du changement sur {d}', { d: s.dn || s.guid }), { icon: 'user', onDone: () => ctx.redraw() });
      }, 'btn-sm', { title: K.t('Lire le journal Sécurité du DC d\'origine (événements 5136, 4728…)') }, 'search') : h('span', { class: 'muted' }, '—')) }],
    sens, { empty: 'Aucun changement sensible relevé.' }),
      plus ? h('div', { class: 'btn-row' }, K.btn(K.t('Afficher {n} alertes plus anciennes', { n: PAGE_SENS }), async () => {
        const suite = await K.get(base + '/sensitive?limit=' + PAGE_SENS + '&offset=' + sens.length);
        sens.push(...suite); plus = suite.length === PAGE_SENS; drawSens();
      }, 'btn-sm btn-ghost', {}, 'chevrons-down')) : null);
    drawSens();
    const nbSens = () => String(sens.length) + (plus ? '+' : '');
    const tChg = changes ? K.table([{ label: 'Heure', render: (x) => K.localDate(x.at) }, { label: 'Objet', render: (x) => h('span', { class: 'mono-sm' }, x.dn || x.guid) },
      { label: 'Attribut', render: (x) => h('code', {}, x.attr === '_dn' ? K.t('nom (DN)') : x.attr) }, { label: 'Avant', render: (x) => avant(x, 2) },
      { label: 'Après', render: (x) => apres(x, 2) }, { label: 'DC d\'origine', render: (x) => x.orig_dsa ? h('span', { class: 'mono-sm', title: x.orig_dsa }, (/^CN=NTDS Settings,CN=([^,]+)/i.exec(x.orig_dsa) || [null, x.orig_dsa])[1]) : '—' }],
    changes, { compact: true, empty: 'Aucun changement depuis la première lecture.' }) : K.note('Contenu du journal : opérateur seulement.', 'info');
    const tMarks = K.table([{ label: 'Heure', render: (m) => K.localDate(m.at) }, { label: 'Changements', render: (m) => String(m.n) },
      { label: 'Empreinte SHA-256', render: (m) => h('code', { class: 'mono-sm', title: m.hash }, m.hash.slice(0, 16) + '…') }], marks.slice(0, 48), { compact: true, empty: 'Aucun point horaire pour l\'instant.' });
    box.append(K.card('Journal', K.panes([['sensibles', K.t('Alertes sensibles ({n})', { n: nbSens() }), zoneSens, 'shield-alert'],
      ['changements', 'Changements récents', tChg, 'list'], ['points', 'Points horaires', tMarks, 'clock']], 'sensibles'), null, 'list-checks'));
  }

  /* ================================================================== onglet Restauration */
  function restaurerFenetre(f, obj, plan, corps, apres) {
    const user = K.input({ maxlength: 500, autocomplete: 'off', spellcheck: 'false', placeholder: 'adm-restauration@exemple.lan' });
    const pw = K.input({ type: 'password', maxlength: 500, autocomplete: 'off' });
    const ra = K.reauthField();
    K.modal(K.t('Restaurer {d}', { d: obj.dn || obj.guid }), h('div', { class: 'form' },
      K.note(h('div', {}, h('strong', {}, K.t('Écriture dans l\'annuaire : l\'objet est ramené à son état du {t}.', { t: K.localDate(corps.at) })), ' ',
        K.t('Des modifications LDAP ordinaires, répliquées vers tous les DC ; les changements faits depuis sur ces attributs sont remplacés.')), 'danger'),
      K.summary([['Objet', h('code', {}, obj.dn || obj.guid)], ['GUID', h('code', {}, obj.guid)], ['Heure visée', K.localDate(corps.at)],
        ['Attributs', corps.attributes ? corps.attributes.join(', ') : K.t('tout l\'objet (sauf effet de sécurité)')],
        ['Opérations', String(plan.ops.length)], ['Empreinte de l\'aperçu', h('code', { class: 'mono-sm' }, plan.digest.slice(0, 16) + '…')]]),
      h('div', { class: 'form-grid' }, K.field('Compte d\'écriture (UPN)', user, 'Droit d\'écrire sur l\'objet (réanimation : « Reanimate Tombstones »).'),
        K.field('Mot de passe', pw, 'Gardé en mémoire le temps de la session, jamais enregistré.')),
      reauthOk() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Restaurer', kind: 'btn-danger-fill', icon: 'rotate-ccw', action: async () => {
        if (!user.value.trim() || !pw.value) { K.toast('Saisir le compte d\'écriture et son mot de passe.', 'error'); return true; }
        const b = Object.assign({}, corps, { digest: plan.digest, user: user.value.trim(), password: pw.value, totp: reauthOk() ? totpVal(ra) : null });
        pw.value = '';
        const r = await K.post(API + '/forests/' + enc(f.id) + '/restore', b);
        K.watchSession(r.session, K.t('Restauration AD de {d}', { d: obj.dn || obj.guid }), { icon: 'rotate-ccw', onDone: () => { if (apres) apres(); } });
      } }], { wide: true, icon: 'rotate-ccw', tone: 'danger' });
  }

  const OPS = { reanimate: ['Réanimer l\'objet supprimé', 'undo-2'], rename: ['Renommer ou déplacer', 'route'], modify: ['Réécrire des attributs', 'pencil'], group: ['Appartenance à un groupe', 'users'] };
  const MODE = { replace: 'remplacer par', add: 'ajouter', delete: 'retirer' };
  function opsListe(plan, etat) {
    return h('ol', { class: 'ad-ops' }, plan.ops.map((o) => {
      const [l, i] = OPS[o.op] || [o.op, 'circle-dot'];
      let det = null;
      if (o.op === 'reanimate') det = h('div', { class: 'mono-sm' }, K.t('nouveau nom : {d}', { d: o.new_dn }));
      else if (o.op === 'rename') det = h('div', { class: 'mono-sm' }, o.rdn + (o.superior ? ' · ' + K.t('sous {s}', { s: o.superior }) : ''));
      else if (o.op === 'group') det = h('div', {}, K.pill(o.action === 'add' ? 'remettre membre' : 'retirer', o.action === 'add' ? 'ok' : 'warn'), ' ', h('code', {}, o.dn));
      else if (o.op === 'modify') {
        det = h('ul', { class: 'ad-mods' }, Object.entries(o.changes).map(([a, lst]) => h('li', {}, h('code', {}, a), ' ',
          lst.map(([m, v]) => h('span', {}, K.t(MODE[m] || m), ' ', m === 'replace' && etat && etat.attributes[a] ? vals(etat.attributes[a], 2) : h('span', { class: 'muted' }, K.plural(v.length, 'valeur')))),
          SECU.some(([k]) => k === a) ? [' ', K.pill('effet de sécurité', 'warn')] : null)));
      }
      return h('li', {}, h('div', { class: 'ad-op-head' }, K.icon(i), h('b', {}, l), o.op !== 'group' ? h('span', { class: 'muted mono-sm' }, o.dn) : null), det);
    }));
  }

  async function ongletRestauration(box, ctx) {
    const f = ctx.foret;
    const base = API + '/forests/' + enc(f.id);
    if (!K.can('operator')) { box.append(K.note('Contenu du journal et restauration : opérateur seulement.', 'info')); return; }
    const q = K.input({ type: 'search', placeholder: 'Nom, DN, GUID ou SID', 'aria-label': 'Rechercher un objet', value: ctx.q || '' });
    const supp = K.check('Objets supprimés seulement', false);
    const res = h('div', { class: 'ad-objs', role: 'list' });
    const zone = h('div', { class: 'ad-objzone' });
    const chercher = async () => {
      const l = await K.get(base + '/objects?limit=100&q=' + enc(q.value.trim()) + (supp.input.checked ? '&deleted=true' : ''));
      K.clear(res);
      if (!l.length) { res.append(h('p', { class: 'muted' }, K.t('Aucun objet ne correspond.'))); return; }
      l.forEach((o) => res.append(h('button', { type: 'button', class: 'ad-obj' + (ctx.sel === o.guid ? ' on' : ''), role: 'listitem', dataset: { g: o.guid },
        onclick: () => { ctx.sel = o.guid; ctx.q = q.value; res.querySelectorAll('.ad-obj').forEach((x) => x.classList.toggle('on', x.dataset.g === o.guid)); choisir(o); } },
      K.icon(/group/.test(o.classes || '') ? 'users' : /computer/.test(o.classes || '') ? 'monitor' : /organizationalunit/.test(o.classes || '') ? 'folder' : /grouppolicycontainer/.test(o.classes || '') ? 'file-text' : 'user', 'ico-sm'),
      h('span', { class: 'ad-obj-dn' }, o.dn || o.guid), o.deleted ? K.pill('supprimé', 'danger') : null, h('span', { class: 'muted' }, K.ago(o.last_change)))));
    };
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); chercher().catch(K.err); } });
    supp.input.addEventListener('change', () => chercher().catch(K.err));

    async function choisir(o) {
      const at = K.input({ type: 'datetime-local', step: 1, 'aria-label': 'Date et heure', value: dtLocal(ctx.at || Math.floor(Date.now() / 1000)) });
      if (f.baseline) at.min = dtLocal(f.baseline);
      const etatBox = h('div');
      const hist = h('div');
      const apercu = h('div', { class: 'ad-plan' });
      let etat = null, plan = null, sig = null;
      const mode = K.choices([{ value: 'all', icon: 'square-stack', title: K.t('Tout l\'objet'), text: K.t('attributs restaurables, sauf ceux à effet de sécurité'), tone: 'restore' },
        { value: 'pick', icon: 'list-checks', title: K.t('Attributs choisis'), text: K.t('seulement les cases cochées'), tone: 'restore' }], 'all', () => { drawEtat(); invalide(); });
      const secu = SECU.map(([k, l, hint]) => ({ k, ...K.check(l, false, { value: k }, hint) }));
      const groupes = K.check('Appartenance aux groupes', true, {}, 'remet ou retire l\'objet des groupes dont il était membre à cette heure (attribut member des groupes)');
      [...secu.map((x) => x.input), groupes.input].forEach((i) => i.addEventListener('change', invalide));
      const btnPlan = K.btn('Aperçu', () => faireApercu(), '', {}, 'eye');
      const btnOk = K.btn('Restaurer…', () => { if (!plan || sig !== JSON.stringify(corps())) { invalide(); K.toast('Les réglages ont changé : afficher à nouveau l\'aperçu.', 'error'); return; } restaurerFenetre(f, o, plan, corps(), () => choisir(o)); },
        'btn-primary', { disabled: true, title: K.can('admin') ? K.t('Afficher l\'aperçu d\'abord') : K.t('administrateur seulement') }, 'rotate-ccw');
      btnOk.disabled = true;
      function invalide() { plan = null; sig = null; K.clear(apercu); btnOk.disabled = true; }
      function choisis() {
        if (mode.val() === 'all') return null;
        const l = [...etatBox.querySelectorAll('input[data-attr]:checked')].map((x) => x.dataset.attr)
          .concat(secu.filter((x) => x.input.checked).map((x) => x.k));
        if (groupes.input.checked) l.push('memberof');
        return l;
      }
      function corps() { return { guid: o.guid, at: epoch(at.value), attributes: choisis() }; }
      function drawEtat() {
        if (!etat) return;
        const pick = mode.val() === 'pick';
        const attrs = Object.keys(etat.attributes).filter((a) => !SECU.some(([k]) => k === a));
        K.add(K.clear(etatBox),
          !etat.known ? K.note('L\'objet n\'était pas encore connu du journal à cette heure.', 'warn') : null,
          etat.dn_at && etat.dn_at[0] && etat.dn_at[0] !== o.dn ? K.note(K.t('À cette heure, l\'objet s\'appelait {d}.', { d: etat.dn_at[0] }), 'info') : null,
          K.table([pick ? { label: '', cls: 'ad-ck', render: (a) => h('input', { type: 'checkbox', 'aria-label': K.t('Restaurer {a}', { a }), dataset: { attr: a }, onchange: invalide }) } : null,
            { label: 'Attribut', render: (a) => h('code', {}, a) }, { label: 'Valeur à cette heure', render: (a) => vals(etat.attributes[a], 4) }].filter(Boolean),
          attrs, { compact: true, empty: 'Aucun attribut relevé à cette heure.' }),
          pick ? h('div', { class: 'ad-secu' },
            K.note(h('div', {}, h('strong', {}, K.t('Ces attributs changent directement les droits, la délégation ou l\'authentification : ils ne sont réécrits que s\'ils sont cochés ici.')),
              ' ', K.t('Vérifier l\'aperçu avant de restaurer.')), 'warn'),
            h('div', { class: 'gc-usage-grid' }, secu.map((x) => x.el))) : K.note(K.t('Les attributs à effet de sécurité ({l}) ne sont jamais réécrits en mode « Tout l\'objet » : choisir « Attributs choisis » et les cocher nommément.', { l: SECU.map(([, n]) => n).join(', ') }), 'info'),
          groupes.el);
      }
      async function lireEtat() {
        invalide();
        if (!at.value) { K.toast('Choisir la date et l\'heure.', 'error'); return; }
        ctx.at = epoch(at.value);
        K.clear(etatBox).append(K.loading());
        etat = await K.get(base + '/objects/' + enc(o.guid) + '?at=' + ctx.at);
        drawEtat();
      }
      async function faireApercu() {
        if (!at.value) { K.toast('Choisir la date et l\'heure.', 'error'); return; }
        const b = corps();
        if (b.attributes && !b.attributes.length) { K.toast('Cocher au moins un attribut.', 'error'); return; }
        const p = await K.post(base + '/restore/plan', b);
        plan = p.ops && p.ops.length && p.digest ? p : null;
        sig = plan ? JSON.stringify(b) : null;
        K.add(K.clear(apercu), h('div', { class: 'label-upper' }, 'Aperçu avant validation'),
          p.impossible ? K.note(h('strong', {}, K.t(p.impossible)), p.authoritative ? 'danger' : 'info') : null,
          (p.warnings || []).length ? K.note(h('ul', { class: 'ad-reasons' }, p.warnings.map((w) => h('li', {}, h('strong', {}, K.t(w))))), 'warn') : null,
          p.ops && p.ops.length ? opsListe(p, etat) : null,
          p.authoritative ? K.card('Restauration autoritaire guidée', K.adProcedure(p.authoritative), null, 'list-ordered') : null,
          plan ? h('div', { class: 'muted mono-sm' }, K.t('Empreinte de l\'aperçu : {d}', { d: plan.digest.slice(0, 16) + '…' })) : null);
        btnOk.disabled = !plan || !K.can('admin');
      }
      at.addEventListener('change', () => { lireEtat().catch(K.err); historique(); });
      const historique = async () => {
        const l = await K.get(base + '/changes?limit=200&guid=' + enc(o.guid));
        K.clear(hist).append(K.table([{ label: 'Heure', render: (x) => K.localDate(x.at) }, { label: 'Attribut', render: (x) => h('code', {}, x.attr === '_dn' ? K.t('nom (DN)') : x.attr) },
          { label: 'Avant', render: (x) => avant(x, 2) }, { label: 'Après', render: (x) => apres(x, 2) },
          { label: '', cls: 'actions', render: (x) => K.btn('Juste avant', () => { at.value = dtLocal(x.at - 1); lireEtat().catch(K.err); }, 'btn-sm btn-ghost', { title: K.t('Choisir l\'heure qui précède ce changement') }, 'history') }],
        l, { compact: true, empty: 'Aucun changement de cet objet depuis la première lecture.' }));
      };
      const autor = K.btn('Procédure autoritaire…', async () => {
        const sub = K.check('Tout le sous-arbre (OU et son contenu)', false);
        const zoneP = h('div');
        const charger = async () => K.clear(zoneP).append(K.adProcedure(await K.get(base + '/authoritative?dn=' + enc(o.dn) + (sub.input.checked ? '&subtree=true' : ''))));
        sub.input.addEventListener('change', () => charger().catch(K.err));
        await charger();
        K.modal(K.t('Restauration autoritaire de {d}', { d: o.dn }), h('div', { class: 'form' },
          K.note(h('strong', {}, K.t('Pour un objet supprimé depuis plus longtemps que la durée de vie des objets supprimés : le journal ne peut plus le réanimer, il faut restaurer un DC et marquer l\'objet autoritaire.')), 'warn'),
          sub.el, zoneP), [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'list-ordered', tone: 'protect' });
      }, 'btn-ghost', {}, 'list-ordered');
      K.add(K.clear(zone), K.card(h('span', { class: 'nocase' }, o.dn || o.guid), h('div', { class: 'form' },
        K.summary([['GUID', h('code', {}, o.guid)], ['SID', o.sid ? h('code', {}, o.sid) : null], ['Classes', o.classes], ['État', o.deleted ? K.pill(K.t('supprimé le {d}', { d: K.localDate(o.deleted_at) }), 'danger') : K.pill('présent', 'ok')],
          ['Vu pour la première fois', K.localDate(o.first_seen)]]),
        h('div', { class: 'form-grid' }, K.field('Revenir à', at, K.t('Heure de votre navigateur ({z}), envoyée en UTC.', { z: K.tz() || 'local' })),
          h('div', { class: 'ad-at-btn' }, K.btn('Afficher l\'état à cette heure', () => lireEtat(), '', {}, 'eye'))),
        h('div', { class: 'label-upper' }, 'Ce qui est restauré'), mode,
        etatBox, h('div', { class: 'btn-row' }, btnPlan, btnOk, o.deleted ? autor : null), apercu,
        K.advanced('Historique de l\'objet', hist)), null, o.deleted ? 'undo-2' : 'rotate-ccw'));
      await lireEtat(); await historique();
    }
    K.add(box, h('div', { class: 'ad-rest' },
      K.card('Objet à restaurer', h('div', { class: 'form' }, h('div', { class: 'search' }, K.icon('search'), q),
        h('div', { class: 'btn-row' }, supp.el, K.btn('Chercher', () => chercher(), 'btn-sm', {}, 'search')), res), null, 'search'),
      zone));
    if (!ctx.sel) zone.append(K.empty('rotate-ccw', 'Choisir un objet', 'Rechercher un utilisateur, un groupe, une OU, une GPO ou un enregistrement DNS, puis l\'heure à laquelle le ramener. kastel montre l\'aperçu des écritures LDAP avant de les faire.', null, true));
    await chercher();
    if (ctx.sel) { const b = res.querySelector('.ad-obj.on'); if (b) b.click(); }
  }

  /* ================================================================== onglet Point propre */
  async function ongletPointPropre(box, ctx) {
    const f = ctx.foret;
    const base = API + '/forests/' + enc(f.id);
    if (!K.can('operator')) { box.append(K.note('Contenu du journal : opérateur seulement.', 'info')); return; }
    const now = Math.floor(Date.now() / 1000);
    const deb = K.input({ type: 'datetime-local', step: 1, value: dtLocal(now - 86400), 'aria-label': 'Début de la fenêtre suspecte' });
    const fin = K.input({ type: 'datetime-local', step: 1, value: dtLocal(now), 'aria-label': 'Fin de la fenêtre suspecte' });
    const out = h('div');
    const t1 = K.input({ type: 'datetime-local', step: 1, value: dtLocal(now - 86400), 'aria-label': 'Première heure' });
    const t2 = K.input({ type: 'datetime-local', step: 1, value: dtLocal(now), 'aria-label': 'Seconde heure' });
    const cmp = h('div');
    const tz = K.t('Heure de votre navigateur ({z}), envoyée en UTC.', { z: K.tz() || 'local' });
    const sensTable = (l) => K.table([{ label: 'Heure', render: (s) => K.localDate(s.at) }, { label: 'Niveau', render: (s) => K.levelPill(s.level) },
      { label: 'Règle', render: (s) => REGLE[s.rule] || s.rule }, { label: 'Détail', render: (s) => h('b', {}, K.t(s.detail)) }, { label: 'Qui', render: (s) => s.who ? K.t(s.who) : '—' }], l, { compact: true, empty: 'Aucun changement sensible.' });
    const chercher = async () => {
      const r = await K.get(base + '/clean-point?start=' + epoch(deb.value) + '&end=' + epoch(fin.value));
      if (!r.first) { K.clear(out).append(K.note(h('strong', {}, K.t('Aucun changement sensible dans cette fenêtre : élargir la fenêtre, ou comparer deux heures ci-dessous.')), 'ok')); return; }
      K.add(K.clear(out), h('div', { class: 'ad-clean' },
        h('div', { class: 'ad-clean-step ad-k-danger' }, h('span', { class: 'label-upper' }, 'Premier changement sensible'), h('b', {}, K.localDate(r.first.at)),
          h('span', {}, K.t(r.first.detail)), r.first.who ? h('span', { class: 'muted' }, K.t('par {w}', { w: K.t(r.first.who) })) : null),
        K.icon('arrow-right', 'ad-clean-arrow'),
        h('div', { class: 'ad-clean-step ad-k-ok' }, h('span', { class: 'label-upper' }, 'Heure conseillée'), h('b', {}, K.localDate(r.restore_before)),
          h('span', {}, K.t('juste avant le premier changement sensible')),
          K.btn('Restaurer un objet à cette heure', () => { ctx.at = r.restore_before; ctx.go('restauration'); }, 'btn-sm', {}, 'rotate-ccw')),
        K.icon('arrow-right', 'ad-clean-arrow'),
        h('div', { class: 'ad-clean-step ' + (r.dc_point ? 'ad-k-ok' : 'ad-k-warn') }, h('span', { class: 'label-upper' }, 'Point de DC conseillé'),
          r.dc_point ? [h('b', {}, r.dc_point.name), h('span', {}, K.t('pris le {d}', { d: K.localDate(r.dc_point.created) })), h('code', { class: 'mono-sm' }, r.dc_point.point_id),
            K.btn('Reprise de forêt', () => ctx.go('foret'), 'btn-sm', {}, 'life-buoy')]
            : h('strong', {}, K.t('Aucun point de DC utilisable avant ce changement.')))),
      r.first_error && r.first_error.id !== r.first.id ? K.note(h('div', {}, h('strong', {}, K.t('Premier changement de niveau erreur : {d}', { d: K.localDate(r.first_error.at) })),
        ' — ', K.t(r.first_error.detail || ''), r.first_error.who ? ' ' + K.t('par {w}', { w: K.t(r.first_error.who) }) : ''), 'danger') : null,
      h('div', { class: 'label-upper' }, K.t('Changements sensibles de la fenêtre ({n})', { n: r.total ?? r.sensitive.length })),
      r.total > r.sensitive.length ? K.note(K.t('Seuls les {n} premiers sont listés : réduire la fenêtre pour voir la suite.', { n: r.sensitive.length }), 'info') : null,
      sensTable(r.sensitive));
    };
    const comparer = async () => {
      const r = await K.get(base + '/compare?t1=' + epoch(t1.value) + '&t2=' + epoch(t2.value));
      const tObj = (l) => K.table([{ label: 'Objet', render: (o) => h('span', { class: 'mono-sm' }, o.dn || o.guid) }, { label: 'Classes', key: 'classes' },
        { label: 'Attributs', render: (o) => h('span', { class: 'ad-vals' }, o.attributes.slice(0, 8).map((a) => h('code', {}, a === '_dn' ? K.t('nom (DN)') : a)), o.attributes.length > 8 ? h('span', { class: 'muted' }, ' ' + K.t('+{n} autres', { n: o.attributes.length - 8 })) : null) }],
      l, { compact: true, empty: 'Aucun.' });
      K.add(K.clear(cmp), h('div', { class: 'ph-stats ad-cmp-stats' }, [[r.created.length, 'créés'], [r.deleted.length, 'supprimés'], [r.modified.length, 'modifiés'], [r.sensitive.length, 'sensibles']].map(([n, l]) =>
        h('span', { class: 'stat-chip' }, h('span', { class: 's-lbl' }, l), h('b', {}, String(n))))),
      K.panes([['modifies', K.t('Modifiés ({n})', { n: r.modified.length }), tObj(r.modified), 'pencil'], ['crees', K.t('Créés ({n})', { n: r.created.length }), tObj(r.created), 'plus'],
        ['supprimes', K.t('Supprimés ({n})', { n: r.deleted.length }), tObj(r.deleted), 'trash-2'], ['sensibles', K.t('Sensibles ({n})', { n: r.sensitive.length }), sensTable(r.sensitive), 'shield-alert']],
      r.sensitive.length ? 'sensibles' : 'modifies'));
    };
    K.add(box,
      K.card('Trouver un point propre', h('div', { class: 'form' },
        h('p', { class: 'muted' }, K.t('Indiquer la fenêtre où l\'attaque ou l\'erreur a pu se produire : kastel cherche le premier changement sensible, l\'heure à laquelle revenir, et le dernier point de DC utilisable pris avant lui.')),
        h('div', { class: 'form-grid' }, K.field('Début de la fenêtre suspecte', deb, tz), K.field('Fin', fin)),
        h('div', { class: 'btn-row' }, K.btn('Chercher un point propre', () => chercher(), 'btn-primary', {}, 'target')), out), null, 'target'),
      K.card('Comparer deux heures', h('div', { class: 'form' },
        h('div', { class: 'form-grid' }, K.field('Première heure', t1, tz), K.field('Seconde heure', t2)),
        h('div', { class: 'btn-row' }, K.btn('Comparer', () => comparer(), '', {}, 'git-compare-arrows')), cmp), null, 'git-compare-arrows'));
    await chercher();
  }

  /* ================================================================== onglet Reprise de forêt */
  function repriseReelle(f, rg) {
    const conf = K.input({ autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Nom de la forêt à recopier' });
    const net = K.input({ value: rg.network || '', maxlength: 80, autocomplete: 'off', placeholder: 'reseau-isole-reprise' });
    const user = K.input({ maxlength: 200, autocomplete: 'off', spellcheck: 'false', placeholder: 'EXEMPLE\\administrateur' });
    const pw = K.input({ type: 'password', maxlength: 500, autocomplete: 'off' });
    const ra = K.reauthField();
    K.modal(K.t('Reprise réelle de la forêt {f}', { f: f.name }), h('div', { class: 'form' },
      K.note(h('div', {}, h('strong', {}, K.t('Un DC par domaine est restauré puis reconfiguré selon le guide de reprise de forêt : rôles FSMO pris, métadonnées des autres DC nettoyées, pool RID relevé, mot de passe de krbtgt changé deux fois.')),
        ' ', K.t('À faire seulement quand la forêt de production est perdue ou compromise.')), 'danger'),
      K.note(h('strong', {}, K.t(ISOLE)), 'warn'),
      K.field('Réseau isolé', net, 'Groupe de ports sans uplink, contrôlé par kastel. Vide : réseau des réglages, sinon seconde carte de l\'appliance.'),
      h('div', { class: 'form-grid' }, K.field('Compte d\'administration de l\'entreprise', user, 'DOMAINE\\compte, membre d\'Enterprise Admins : utilisé par les étapes dans les DC repris.'),
        K.field('Mot de passe', pw, 'Gardé en mémoire le temps de la reprise, jamais enregistré.')),
      K.field(h('span', {}, K.t('Saisir '), h('code', {}, f.name), K.t(' pour confirmer')), conf),
      reauthOk() ? ra.field : null), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Lancer la reprise', kind: 'btn-danger-fill', icon: 'triangle-alert', action: async () => {
        if (!user.value.trim() || !pw.value) { K.toast('Saisir le compte d\'administration de l\'entreprise et son mot de passe.', 'error'); user.focus(); return true; }
        if (conf.value !== f.name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
        const b = { confirm: conf.value, network: net.value.trim(), user: user.value.trim(), password: pw.value, totp: reauthOk() ? totpVal(ra) : null };
        pw.value = '';   // jamais gardé dans la page
        const r = await K.post(API + '/forests/' + enc(f.id) + '/recovery/run', b);
        K.watchSession(r.session, K.t('Reprise de la forêt {f}', { f: f.name }), { icon: 'life-buoy', onDone: () => K.refresh() });
      } }], { wide: true, icon: 'triangle-alert', tone: 'danger' });
  }

  function essaiDetail(t) {
    const doms = (t.detail && t.detail.domains) || [];
    K.modal(K.t('Essai du {d}', { d: K.localDate(t.started) }), h('div', { class: 'form' },
      K.summary([['Mode', t.mode === 'test' ? K.t('test planifié ou manuel (VM supprimées après)') : K.t('reprise réelle')], ['Résultat', t.ok === null ? K.pill('en cours', 'info', 'activity') : K.pill(t.ok ? 'réussi' : 'échec', t.ok ? 'ok' : 'danger')],
        ['RTO mesuré', t.rto_s ? K.span(t.rto_s) : null], ['Réseau isolé', t.detail && t.detail.network], ['Session', t.session_id ? h('a', { href: '#/sessions?sel=' + enc('s:' + t.session_id) }, h('code', {}, t.session_id)) : null]]),
      doms.map((d) => d.error ? K.note(h('strong', {}, K.t(d.error)), 'danger') : h('div', { class: 'ad-essai-dom' },
        h('div', { class: 'ad-op-head' }, K.icon('network'), h('b', {}, d.domain), h('span', { class: 'muted' }, K.t('DC {n} · VM {v} · restauré en {s}', { n: d.dc, v: d.vm, s: K.secs(d.restore_s) }))),
        h('ul', { class: 'verif-steps' }, (d.steps || []).map((s) => h('li', { class: s.ok ? 'ok' : 'ko' }, K.icon(s.ok ? 'circle-check' : 'circle-x'),
          h('span', {}, K.t(s.label), !s.ok && s.detail && s.detail.error ? h('div', { class: 'txt-danger' }, K.t(s.detail.error)) : null), h('span', { class: 'muted' }, K.secs(s.seconds)))))))),
    [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'list-checks', tone: 'protect' });
  }

  /* Erreur du plan « domaine : raison » (annuaire_foret.plan) : domaine en gras, raison traduite à part. */
  const erreurPlan = (e) => {
    const i = e.indexOf(' : ');
    return h('li', {}, i > 0 && !/\s/.test(e.slice(0, i)) ? [h('strong', {}, e.slice(0, i)), K.lang === 'fr' ? ' : ' : ': ', h('strong', {}, K.t(e.slice(i + 3)))] : h('strong', {}, K.t(e)));
  };

  async function ongletForet(box, ctx) {
    const f = ctx.foret;
    const base = API + '/forests/' + enc(f.id);
    const r = await K.get(base + '/recovery');
    const { plan: pl, settings: rg, tests } = r;
    const der = tests.find((t) => t.mode === 'test' && t.ok !== null);
    const prochain = rg.test_every_days ? (der ? der.started + rg.test_every_days * 86400 : null) : null;
    const pret = !pl.errors.length && pl.domains.length;
    const ages = Object.fromEntries(ctx.dc.domains.map((x) => [x.domain, x.state]));   // âge du dernier point par domaine
    const acts = h('div', { class: 'btn-row' },
      K.can('operator') ? K.btn('Tester maintenant', async () => {
        const s = await K.post(base + '/recovery/test');
        K.watchSession(s.session, K.t('Test de reprise de la forêt {f}', { f: f.name }), { icon: 'badge-check', onDone: () => ctx.redraw() });
      }, 'btn-primary', { disabled: !pret }, 'badge-check') : null,
      K.can('admin') ? K.btn('Reprise réelle…', () => repriseReelle(f, rg), 'btn-danger', { disabled: !pret }, 'triangle-alert') : null);
    const essaiPill = (t) => t.ok === null ? K.pill('en cours', 'info', 'activity') : K.pill(t.ok ? 'réussi' : 'échec', t.ok ? 'ok' : 'danger');
    K.add(box, K.note(h('div', {}, h('strong', {}, K.t(ISOLE)), ' ', K.t('Le test planifié restaure un DC par domaine sous un nom en « -kastel-test- », sur le groupe de ports isolé, joue les étapes du guide de reprise de forêt, mesure le RTO puis supprime les VM.'), ' ', K.t('Il demande un identifiant invité « ad-reprise » (administrateur de l\'entreprise) lié à chaque DC choisi ; la reprise réelle demande ce compte à la main.')), 'warn'),
      h('div', { class: 'ph-stats ad-cmp-stats' }, [
        [K.t('Dernier test'), der ? h('span', {}, essaiPill(der), ' ', K.ago(der.started)) : K.t('jamais')],
        [K.t('RTO mesuré'), der && der.rto_s ? K.span(der.rto_s) : '—'],
        [K.t('Prochain test'), !rg.test_every_days ? K.t('jamais (désactivé)') : prochain ? K.localDate(prochain) : K.t('au prochain passage')],
        [K.t('Domaines'), String(pl.domains.length)]].map(([l, v]) => h('span', { class: 'stat-chip' }, h('span', { class: 's-lbl' }, l), h('b', {}, v)))),
      K.card(h('span', {}, K.t('Plan de reprise'), h('small', {}, f.name)), h('div', { class: 'form' },
        pl.errors.length ? K.note(h('div', {}, h('strong', {}, K.t('Plan incomplet : test et reprise impossibles.')), h('ul', { class: 'ad-reasons' }, pl.errors.map(erreurPlan))), 'danger') : null,
        pl.domains.length ? h('ol', { class: 'ad-plan-doms' }, pl.domains.map((d) => h('li', { class: 'ad-plan-dom' },
          h('div', { class: 'ad-op-head' }, K.icon('network'), h('b', {}, d.domain), d.root ? K.badge('racine de la forêt') : null),
          K.summary([['DC restauré', h('span', {}, h('b', {}, d.dc.name), d.dc.vm_name && d.dc.vm_name !== d.dc.name ? h('span', { class: 'muted' }, ' · ' + K.t('VM {v}', { v: d.dc.vm_name })) : null, ' ', d.dc.gc ? K.badge('GC') : null, fsmoBadges(d.dc.fsmo))],
            ['Point', h('span', { class: 'ad-roles' }, K.localDate(d.point.created), h('code', { class: 'mono-sm' }, d.point.id), ages[d.domain] ? agePill(ages[d.domain]) : null)],
            ['Autres DC à nettoyer', d.others.length ? h('span', { class: 'ad-vals' }, d.others.map((o) => h('code', {}, o))) : K.t('aucun')]]),
          K.advanced(K.t('{n} étapes', { n: d.steps.length }), h('ol', { class: 'ad-steps' }, d.steps.map((s) => h('li', {}, K.t(s.label)))))))) : null), acts, 'list-ordered'),
      h('div', { class: 'ad-grid2' },
        K.card('Réglages de la reprise', (() => {
          const ro = !K.can('admin');
          const every = K.input({ type: 'number', min: 0, max: 365, value: rg.test_every_days, class: 'input input-num', disabled: ro });
          const net = K.input({ value: rg.network || '', maxlength: 80, placeholder: 'reseau-isole-reprise', disabled: ro });
          const ds = K.input({ value: rg.datastore || '', maxlength: 80, placeholder: 'banque-essais', disabled: ro });
          const ntp = K.input({ value: rg.ntp || '', maxlength: 1100, placeholder: 'ntp1.exemple.lan ntp2.exemple.lan', disabled: ro });
          const raR = K.reauthField();
          return h('div', { class: 'form' },
            h('div', { class: 'form-grid' }, K.field('Tester tous les (jours)', every, '0 : jamais de test planifié.'), K.field('Réseau isolé', net, 'Vide : seconde carte de l\'appliance.')),
            h('div', { class: 'form-grid' }, K.field('Banque de données', ds, 'Vide : la plus libre de l\'hôte de l\'appliance.'), K.field('Serveurs de temps du PDC', ntp, 'Noms ou adresses séparés par une espace (4 au plus).')),
            ro || !reauthOk() ? null : h('div', { class: 'form-grid' }, raR.field),
            ro ? null : h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
              const totp = reauthOk() ? totpVal(raR) : null;
              if (reauthOk() && !totp) { K.toast('Saisir la ré-authentification.', 'error'); raR.inp.focus(); return; }
              await K.put(base + '/recovery', { test_every_days: +every.value, network: net.value.trim(), datastore: ds.value.trim(), ntp: ntp.value.trim(), totp });
              raR.inp.value = '';
              K.toast('Réglages enregistrés.', 'ok'); ctx.redraw();
            }, 'btn-primary', {}, 'save')));
        })(), null, 'settings'),
        K.card('Essais passés', K.table([{ label: 'Début', render: (t) => K.localDate(t.started) }, { label: 'Mode', render: (t) => t.mode === 'test' ? K.badge('test') : K.badge('reprise', 'danger') },
          { label: 'Résultat', render: essaiPill }, { label: 'RTO', render: (t) => t.rto_s ? K.span(t.rto_s) : '—' },
          { label: '', cls: 'actions', render: (t) => K.btn('Détail', () => essaiDetail(t), 'btn-sm', {}, 'eye') }], tests, { compact: true, empty: 'Aucun essai pour l\'instant.' }), null, 'history')));
  }

  /* ================================================================== page */
  const RENDU = { dcs: ongletDcs, journal: ongletJournal, restauration: ongletRestauration, 'point-propre': ongletPointPropre, foret: ongletForet };

  K.pages.ad = {
    title: 'Active Directory',
    async render(el, q) {
      const [dc, forests] = await Promise.all([K.get(API + '/dcs'), K.get(API + '/forests')]);
      const ctx = { dc, forests, tab: ONGLETS.some(([k]) => k === q.get('onglet')) ? q.get('onglet') : 'dcs', sel: null, at: null, q: '' };
      ctx.foret = forests.find((x) => x.id === q.get('foret')) || forests[0] || null;
      const alerte = dc.domains.filter((d) => d.state !== 'ok').length;
      el.append(K.pageHead(null, 'Contrôleurs de domaine sauvegardés sans risque de retour arrière USN, journal continu de l\'annuaire, retour d\'un objet à une heure précise et reprise de forêt testée.', null,
        { stats: [[null, String(dc.dcs.length), 'DC'], [null, String(dc.domains.length), 'domaines'], [null, String(alerte), 'domaines à surveiller'], [null, String(forests.length), 'forêts journalisées']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'ad'));
      const barre = h('div', { class: 'ad-tabs', role: 'tablist', 'aria-label': 'Active Directory' });
      const outils = h('div', { class: 'ad-tools' });
      const zone = h('div', { class: 'ad-zone' });
      const boutons = ONGLETS.map(([k, label, icon], i) => h('button', { type: 'button', class: 'ad-tab', role: 'tab', id: 'ad-t-' + k, 'aria-controls': 'ad-p-' + k, dataset: { k },
        onclick: () => ctx.go(k),
        onkeydown: (e) => {
          const n = ONGLETS.length;
          const j = { ArrowRight: (i + 1) % n, ArrowLeft: (i + n - 1) % n, Home: 0, End: n - 1 }[e.key];
          if (j === undefined) return;
          e.preventDefault();
          ctx.go(ONGLETS[j][0], true);
        } }, K.icon(icon), label));
      K.add(barre, ...boutons);
      const choixForet = () => {
        if (ctx.tab === 'dcs') return null;
        const s = K.select(forests.map((x) => [x.id, x.name]), ctx.foret && ctx.foret.id, { 'aria-label': 'Forêt' });
        s.addEventListener('change', () => { ctx.foret = forests.find((x) => x.id === s.value); ctx.sel = null; K.setQuery({ foret: s.value }); ctx.redraw(); });
        return h('div', { class: 'ad-tools-row' }, forests.length > 1 ? h('label', { class: 'ad-foret' }, h('span', { class: 'label-upper' }, 'Forêt'), s) : null,
          h('div', { class: 'tb-spacer' }), K.can('admin') ? K.btn('Déclarer une forêt', () => editForet(null, (r) => { K.setQuery({ foret: r.id }); K.refresh(); }), 'btn-sm', {}, 'plus') : null);
      };
      ctx.redraw = async () => {
        const k = ctx.tab;
        const panel = h('div', { class: 'ad-panel', role: 'tabpanel', id: 'ad-p-' + k, 'aria-labelledby': 'ad-t-' + k, tabindex: '0' });
        K.clear(outils).append(choixForet() || '');
        K.clear(zone).append(panel);
        if (k !== 'dcs' && !ctx.foret) {
          panel.append(K.empty('history', 'Aucune forêt journalisée', 'Déclarer la forêt (DC en ldaps://, compte du journal avec « Replicating Directory Changes » seulement) : kastel relève chaque modification de l\'annuaire avec sa valeur précédente.',
            K.can('admin') ? [K.btn('Déclarer une forêt', () => editForet(null, (r) => { K.setQuery({ foret: r.id }); K.refresh(); }), 'btn-primary', {}, 'plus')] : null));
          return;
        }
        panel.append(K.loading());
        const box = h('div', { class: 'ad-body' });
        try { await RENDU[k](box, ctx); } catch (e) { box.append(K.note(K.t('Erreur : ') + (e.detail || e.message), 'danger')); }
        if (ctx.tab !== k) return;
        K.clear(panel).append(box);
      };
      ctx.go = (k, focus) => {
        ctx.tab = k;
        K.setQuery({ onglet: k === 'dcs' ? null : k, foret: ctx.foret && k !== 'dcs' ? ctx.foret.id : null });
        boutons.forEach((b) => { const on = b.dataset.k === k; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); });
        ctx.redraw();
      };
      el.append(barre, outils, zone);
      boutons.forEach((b) => { const on = b.dataset.k === ctx.tab; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; });
      await ctx.redraw();
    }
  };
})();
