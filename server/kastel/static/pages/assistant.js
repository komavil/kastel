// SPDX-License-Identifier: AGPL-3.0-or-later
/* kastel — ce que kastel ajoute à l'assistant de premier démarrage de ksocle (étapes Machine et Sauvegarde de
   l'application, restauration d'un .kbak), marque et textes de la page de connexion, puis lancement de l'interface. */
'use strict';
(function () {
  const { h } = K;

  /* Zone d'une étape, sous la classe racine des styles de kastel ; messages d'erreur dans l'étape. */
  function etape(zone, intro) {
    const el = h('div', { class: 'kastel k-etape' }, intro ? h('p', { class: 'wiz-lead' }, intro) : null);
    zone.replaceChildren(el);
    const err = h('div', { role: 'alert' });
    const appel = (session, erreur) => (methode, url, corps) => K.api(methode, url, corps, { publique: true, headers: { 'X-Setup-Token': session } })
      .catch((e) => { if (!(erreur && erreur(e))) K.clear(err).append(K.note(e.detail || e.message, 'danger')); throw e; });
    return { el, err, appel };
  }
  const bouton = (libelle, faire, classe, icone) => {
    const b = h('button', { type: 'button', class: 'btn ' + (classe || '') }, icone ? K.icon(icone) : null, libelle);
    b.addEventListener('click', async () => { b.disabled = true; try { await faire(); } catch (_) { /* message déjà dans l'étape */ } b.disabled = false; });
    return b;
  };

  /* Machine : nom d'hôte, fuseau, NTP ; « Passer » garde les valeurs du déploiement. */
  async function machine(zone, { session, suite, erreur }) {
    const z = etape(zone, 'Valeurs reprises du déploiement, modifiables ici ou plus tard dans Administration > Système.');
    const api = z.appel(session, erreur);
    let s = {};
    try { s = await api('GET', '/api/v1/setup/machine'); } catch (_) { s = {}; }
    const hn = K.input({ value: s.hostname || '', maxlength: 63 });
    const tz = K.input({ value: s.timezone || 'Europe/Paris', maxlength: 64 });
    const ntp = K.input({ value: (s.ntp || []).join(', ') });
    z.el.append(h('div', { class: 'form' },
      K.row(K.field('Nom d\'hôte', hn, 'minuscules, chiffres et -'), K.field('Fuseau horaire', tz, 'ex. Europe/Paris, UTC')),
      K.field('Serveurs NTP', ntp, 'Séparés par des virgules ; vide : serveurs du DHCP.'), z.err,
      h('div', { class: 'btn-row' }, bouton('Passer', () => suite(), 'btn-ghost'),
        bouton('Continuer', async () => { await api('PUT', '/api/v1/setup/machine', { hostname: hn.value.trim(), timezone: tz.value.trim(), ntp: K.lines(ntp.value) }); suite(); }, 'btn-primary'))));
    hn.focus();
  }

  /* Sauvegarde de l'application (.kbak) : proposée dès l'assistant, quotidienne à 02:00 par défaut. */
  function sauvegarde(zone, { session, suite, erreur }) {
    const z = etape(zone, 'Fichier .kbak chiffré avec tout l\'état de l\'appliance (pas les données des dépôts), envoyé chaque jour vers un NAS ou un serveur : il remet une appliance neuve dans le même état.');
    const api = z.appel(session, erreur);
    const dest = K.abDestForm({ type: 'smb' }, {});
    const time = K.input({ type: 'time', value: '02:00' });
    const ret = K.input({ type: 'number', min: 1, max: 365, value: 14 });
    const pass = K.input({ type: 'password', autocomplete: 'new-password' });
    const pass2 = K.input({ type: 'password', autocomplete: 'new-password' });
    const vers = () => ({ destination: dest.value(), destination_password: dest.password() || null });
    z.el.append(h('div', { class: 'form' }, dest.el,
      h('div', { class: 'form-grid' }, K.field('Heure', time, 'Quotidienne, heure locale de l\'appliance.'), K.field('Fichiers gardés', ret)),
      h('div', { class: 'form-grid' }, K.field('Phrase de passe du fichier', pass, '12 caractères minimum, à garder hors de l\'appliance.'), K.field('Confirmation', pass2)),
      z.err,
      h('div', { class: 'btn-row' }, bouton('Passer', () => suite(), 'btn-ghost'),
        bouton('Tester la destination', async () => {
          const r = await api('POST', '/api/v1/setup/appbackup/test', vers());
          K.clear(z.err).append(K.note(K.t('Destination joignable en {ms} ms ({n} fichier(s) .kbak déjà présents).', { ms: r.ms, n: r.files }), 'ok'));
        }, '', 'cable'),
        bouton('Enregistrer', async () => {
          if (pass.value !== pass2.value) { K.clear(z.err).append(K.note('Les phrases de passe diffèrent.', 'danger')); return; }
          await api('PUT', '/api/v1/setup/appbackup/settings', { enabled: true, time: time.value, retention: +ret.value, passphrase: pass.value || null, ...vers() });
          suite();
        }, 'btn-primary', 'save'))));
  }

  /* Restauration d'un .kbak sur une appliance neuve : la session ouverte par le code de premier accès suffit. */
  function restaurer(zone, { session, retour }) {
    const z = etape(zone, 'Source : un fichier .kbak de ce poste, ou la destination des sauvegardes planifiées (NAS, serveur SFTP, export NFS du dépôt kastel).');
    const entetes = { 'X-Setup-Token': session };
    const poster = (u, b) => K.api('POST', '/api/v1/setup/appbackup/' + u, b, { publique: true, headers: entetes });
    const dest = K.abDestForm({ type: 'smb' }, { setup: true });
    const vers = () => ({ destination: dest.value(), destination_password: dest.password() || null });
    const flow = K.abRestoreFlow({
      upload: (f) => K.abUpload('/api/v1/setup/appbackup/upload', f, entetes),
      list: () => poster('files', vers()),
      fetch: (name) => poster('fetch', { ...vers(), name }),
      preview: (token, passphrase) => poster('preview', { token, passphrase }),
      apply: (token, passphrase, identity) => poster('apply', { token, passphrase, identity }),
    }, { onDone: (r) => { if (r.restart === 'service') K.abAfterRestart(z.el); } });
    z.el.append(h('div', { class: 'form' }, K.advanced('Destination des sauvegardes planifiées', dest.el), flow,
      h('div', { class: 'btn-row' }, h('button', { type: 'button', class: 'btn btn-ghost', onclick: () => retour() }, K.icon('chevron-left'), 'Nouvelle installation'))));
  }

  K.TEXTES = [['k.machine', 'Machine'], ['k.sauvegarde', 'Sauvegarde de l\'application'],
    ['cnx.tagline', 'Sauvegarde des machines virtuelles vSphere, Proxmox VE et Hyper-V dans un dépôt ouvert, chiffré et dédupliqué : chaque point est restauré et testé automatiquement pour prouver le RPO.'],
    ['apropos.desc', 'Sauvegarde et reprise des VM vSphere, Proxmox VE et Hyper-V']];
  K.SOCLE = {
    appli: 'kastel', accueil: '#/dashboard',
    marque: (grand) => h('span', { class: 'marque' + (grand ? ' marque-lg' : '') }, h('img', { src: '/static/logo.svg', alt: '' }), h('span', { class: 'k-mot' }, h('b', {}, 'k'), 'astel')).outerHTML,
    fonctions: ['Incrémental permanent (CBT)', 'Dépôt chiffré et dédupliqué', 'Tests de restauration, RPO prouvé', 'Recherche globale de fichiers',
      'Restauration de VM et de fichiers', 'SLA par dossier ou étiquette'],
    etapesInstallation: [{ id: 'machine', titre: 'k.machine', rendre: machine }, { id: 'sauvegarde', titre: 'k.sauvegarde', rendre: sauvegarde }],
    restaurer,
  };
  K.demarrer();
})();
