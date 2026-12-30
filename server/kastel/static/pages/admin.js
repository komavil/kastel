/* kastel — pages d'administration propres à kastel : Plugin vSphere Client, Réglages (onglets Général et Retours de
   compatibilité, pages/retours.js), Système, Mises à jour, Configuration. Comptes et accès, Setup, Sécurité, Alertes,
   Journaux, Audit et À propos : pages communes de ksocle. */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;

  /* ------------------------------------------------------------------ plugin du vSphere Client (extension vCenter) */
  async function pluginCard() {
    const body = h('div', { class: 'form' });
    const card = K.card('Plugin du vSphere Client', body, null, 'puzzle');
    const vcs = await K.get('/api/v1/vcenters');
    if (!vcs.length) { body.append(K.empty('server', 'Aucun vCenter', 'Ajouter d\'abord un vCenter.', null, true)); return card; }
    const vcSel = K.select(vcs.map((v) => [v.id, v.name || v.host]), vcs[0].id);
    const url = K.input({ autocomplete: 'off' });
    const etat = h('div');
    const charger = async () => {
      K.clear(etat).append(K.loading('Lecture de l\'état dans vCenter…'));
      let st;
      try { st = await K.get('/api/v1/plugin?vcenter_id=' + encodeURIComponent(vcSel.value)); } catch (e) {
        K.clear(etat).append(K.note(K.t('État illisible : {e}', { e: e.detail || e.message }), 'danger')); return;
      }
      if (!url.value && st.settings && st.settings.public_url) url.value = st.settings.public_url;
      permis.input.checked = !!(st.settings && st.settings.update_allowed);
      if (st.error) { K.clear(etat).append(K.note(K.t('État illisible : {e}', { e: K.t(st.error) }), 'warn')); return; }
      K.clear(etat).append(K.summary([
        ['vCenter', st.vcenter],
        ['État', st.registered ? K.pill('enregistré', 'ok') : K.pill('non enregistré', 'off')],
        ['Version', st.registered ? (st.version + (st.current ? '' : ' ' + K.t('(différente de l\'appliance : réenregistrer)'))) : '—'],
        ['URL du manifeste', st.url ? h('span', { class: 'mono-sm wrap' }, st.url) : '—'],
        ['Empreinte du certificat', st.thumbprint ? h('span', { class: 'mono-sm wrap' }, st.thumbprint) : '—'],
      ]), h('div', { class: 'btn-row' },
        K.btn(st.registered ? 'Réenregistrer' : 'Enregistrer dans vCenter', async () => {
          const r = await K.post('/api/v1/plugin/register', { vcenter_id: vcSel.value, public_url: url.value.trim() || null });
          K.toast(K.t('Plugin {a} dans {v} : les sessions du vSphere Client le chargent à la prochaine connexion.', { a: K.t(r.action), v: r.vcenter }), 'ok');
          await charger();
        }, 'btn-primary', {}, 'cable'),
        st.registered ? K.btn('Retirer de vCenter', () => {
          K.confirmDanger('Retirer le plugin', K.t('Le plugin kastel disparaîtra du vSphere Client de {v}. Les SLA et les sauvegardes ne changent pas.', { v: st.vcenter }), st.vcenter, async () => {
            await K.post('/api/v1/plugin/unregister', { vcenter_id: vcSel.value });
            K.toast('Plugin retiré.', 'ok');
            await charger();
          });
        }, 'btn-danger', {}, 'unplug') : null));
    };
    // mise à jour de l'appliance depuis l'onglet Situation du plugin : désactivée par défaut, ré-authentification
    const permis = K.check('Autoriser la mise à jour de l\'appliance depuis le plugin du vSphere Client', false, {},
      'Un administrateur kastel (Kastel.Admin) peut alors lancer la mise à jour depuis le vSphere Client, en retapant le nom de la machine. Désactivé par défaut.');
    permis.input.addEventListener('change', async () => {
      const voulu = permis.input.checked;
      const totp = await K.askTotp(voulu ? 'Autoriser la mise à jour depuis le plugin' : 'Interdire la mise à jour depuis le plugin',
        voulu ? 'Un administrateur connecté au vSphere Client pourra mettre à jour l\'appliance sans passer par cette interface.' : null);
      if (totp === null) { permis.input.checked = !voulu; return; }
      try {
        const r = await K.put('/api/v1/plugin/update-allowed', { allowed: voulu, totp: totp || null });
        permis.input.checked = !!r.update_allowed;
        K.toast(r.update_allowed ? 'Mise à jour depuis le plugin autorisée.' : 'Mise à jour depuis le plugin interdite.', 'ok');
      } catch (e) { permis.input.checked = !voulu; K.err(e); }
    });
    vcSel.addEventListener('change', charger);
    body.append(K.note('Ajoute au vSphere Client un onglet kastel (VM, dossiers, centres de données) : SLA effectif, points, sauvegarde et restauration, selon les privilèges vCenter de l\'utilisateur.', 'info'),
      h('div', { class: 'form-grid' }, K.field('vCenter', vcSel),
        K.field('URL publique de kastel', url, 'Adresse où le vSphere Client joint l\'appliance (https://nom[:port]). Vide : adresse du certificat de l\'appliance.')),
      etat, permis.el);
    charger();
    return card;
  }

  K.pages.plugin = {
    title: 'Plugin vSphere Client',
    async render(el) {
      el.append(K.pageHead(null, 'Extension de vCenter : enregistrement, version et mise à jour de l\'appliance depuis le vSphere Client.'));
      el.append(await pluginCard());
    }
  };

  K.pages.settings = {
    title: 'Réglages',
    async render(el, q) {
      el.append(K.pageHead(null, 'Réglages propres à kastel : reflet des SLA dans vCenter par étiquettes, adresse du code source et retours de compatibilité anonymes.'));
      // onglets (règle 3.5 : page dense → un onglet par fonction), onglet gardé dans l'adresse (?t=retours)
      const ONGLETS = [['general', 'Général', 'settings'], ['retours', 'Retours de compatibilité', 'send']];
      let cur = q && q.get('t') === 'retours' ? 'retours' : 'general';
      const zone = h('div');
      const barre = h('div', { class: 'chips', style: 'display:inline-flex;margin:4px 0 16px', role: 'tablist', 'aria-label': 'Réglages' });
      const dessine = async (k, focus) => {
        cur = k;
        K.setQuery({ t: k === 'general' ? null : k });
        barre.querySelectorAll('.chip').forEach((b) => { const on = b.dataset.k === k; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); });
        const box = h('div', { role: 'tabpanel', id: 'reglages-' + k, 'aria-labelledby': 'reglages-t-' + k });
        K.clear(zone).append(box);
        try { await (k === 'retours' ? K.fbSettings(box) : ongletGeneral(box)); } catch (e) { K.clear(box).append(K.note(K.t('Erreur : ') + (e.detail || e.message), 'danger')); }
      };
      ONGLETS.forEach(([k, label, icon], i) => {
        barre.append(h('button', { type: 'button', class: 'chip' + (k === cur ? ' on' : ''), role: 'tab', id: 'reglages-t-' + k, 'aria-controls': 'reglages-' + k,
          'aria-selected': k === cur ? 'true' : 'false', tabindex: k === cur ? '0' : '-1', dataset: { k }, onclick: () => dessine(k),
          onkeydown: (e) => {
            if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
            e.preventDefault();
            dessine(ONGLETS[(i + (e.key === 'ArrowRight' ? 1 : ONGLETS.length - 1)) % ONGLETS.length][0], true);
          } }, K.icon(icon), label));
      });
      el.append(barre, zone);
      await dessine(cur);
    }
  };

  async function ongletGeneral(el) {
    const s = await K.get('/api/v1/settings');
    const tags = K.check('Étiqueter chaque VM protégée dans vCenter (catégorie kastel-sla, une étiquette par SLA)', !!s.tag_sync, {},
      'Le SLA effectif de chaque VM est ainsi visible dans le vSphere Client et le plugin kastel.');
    tags.input.addEventListener('change', async () => {
      try { await K.put('/api/v1/settings/tag-sync', { enabled: tags.input.checked }); K.toast('Réglage enregistré.', 'ok'); } catch (e) { K.err(e); }
    });
    el.append(K.card('Étiquettes vCenter', h('div', { class: 'form' }, tags.el), null, 'tag'));
    const ab = await K.get('/api/v1/about');
    const src = K.input({ value: ab.source_url, autocomplete: 'off' });
    el.append(K.card('Code source (AGPL §13)', h('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault();
      await K.put('/api/v1/settings/about', { source_url: src.value.trim() });
      K.toast('Adresse du code source enregistrée.', 'ok'); K.refresh();
    } }, K.note('Adresse affichée dans « À propos » : la licence AGPL-3.0-or-later donne à tout utilisateur de l\'appliance par le réseau le droit d\'obtenir le code source correspondant, modifications comprises.', 'info'),
    h('div', { class: 'form-grid' }, K.field('Adresse du code source', src, 'URL https ; vide : dépôt public de kastel.')),
    h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('save'), 'Enregistrer'))), null, 'scroll-text'));
  }

  /* ------------------------------------------------------------------ système (règle commune § 3.3) */
  K.pages.system = {
    title: 'Système',
    async render(el) {
      const s = await K.get('/api/v1/system');
      const net = s.network || {}, cert = s.certificate || {};
      el.append(K.pageHead(null, 'Machine, nom d\'hôte, heure et NTP, réseau de management, certificat HTTPS et alimentation de l\'appliance.'));
      el.append(K.card('Machine', K.summary([['Nom d\'hôte', s.hostname], ['Système', s.os], ['Version', 'kastel ' + s.version], ['Moteur de données', s.engine || '—'],
        ['En service depuis', s.uptime_s ? K.span(s.uptime_s) : '—'], ['Charge', s.load ? s.load.map((x) => K.num(x, 2)).join(' · ') : '—'],
        ['Mémoire', s.mem_total ? K.t('{l} libres sur {t}', { l: K.bytes(s.mem_available), t: K.bytes(s.mem_total) }) : '—'],
        ['Heure', h('span', {}, K.date(s.time), ' ', s.ntp_synchronized === true ? K.pill('synchronisée', 'ok') : s.ntp_synchronized === false ? K.pill('non synchronisée', 'warn') : null)],
        ['Fuseau', s.timezone || '—'], ['Serveurs NTP', (s.ntp || []).join(', ') || K.t('serveurs du DHCP')]]), null, 'server-cog'));
      if (!K.can('admin')) return;
      // ---------------------------------------------------------- réglages de la machine
      const hn = K.input({ value: s.hostname || '', maxlength: 63 });
      const tz = K.input({ value: s.timezone || 'Europe/Paris', maxlength: 64 });
      const ntp = K.input({ value: (s.ntp || []).join(', ') });
      el.append(K.card('Réglages de la machine', h('form', { class: 'form', onsubmit: async (e) => {
        e.preventDefault();
        const totp = await K.askTotp('Réglages de la machine', 'Le serveur de temps décide des expirations et des rétentions.');
        if (totp === null) return;
        try {
          await K.put('/api/v1/system/host', { totp, hostname: hn.value.trim(), timezone: tz.value.trim(), ntp: K.lines(ntp.value) });
          K.toast('Réglages de la machine enregistrés.', 'ok'); K.refresh();
        } catch (er) { K.err(er); }
      } }, h('div', { class: 'form-grid' }, K.field('Nom d\'hôte', hn, 'minuscules, chiffres et -'), K.field('Fuseau horaire', tz, 'ex. Europe/Paris, UTC'),
        K.field('Serveurs NTP', ntp, 'Séparés par des virgules ; vide : serveurs du DHCP.')),
      h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('save'), 'Enregistrer'))), null, 'settings'));
      // ---------------------------------------------------------- réseau
      const nc = s.network_config || {};
      const mode = K.select([['dhcp', 'DHCP'], ['static', K.t('Adresse fixe')]], nc.mode || (net.address && !nc.mode ? 'dhcp' : 'dhcp'));
      const ip = K.input({ value: nc.address || net.address || '', placeholder: '192.0.2.20/24' });
      const gw = K.input({ value: nc.gateway || net.gateway || '' });
      const dns = K.input({ value: (nc.dns || net.dns || []).join(', ') });
      const dom = K.input({ value: nc.domain || net.domain || '' });
      el.append(K.card('Réseau', h('form', { class: 'form', onsubmit: (e) => {
        e.preventDefault();
        K.confirmDanger('Changer le réseau', 'La carte de management est reconfigurée tout de suite : si l\'adresse change, rouvrir l\'interface à la nouvelle adresse.', 'reseau', async (_n, totp) => {
          await K.put('/api/v1/system/network', { totp, mode: mode.value, address: ip.value.trim() || null, gateway: gw.value.trim() || null, dns: K.lines(dns.value), domain: dom.value.trim() || null });
          K.toast('Réseau enregistré.', 'ok');
        });
      } }, K.summary([['Adresse actuelle', net.address], ['Passerelle', net.gateway], ['DNS', (net.dns || []).join(', ')], ['Domaine', net.domain]]),
      h('div', { class: 'form-grid' }, K.field('Mode', mode), K.field('Adresse/préfixe', ip), K.field('Passerelle', gw), K.field('DNS', dns, 'Séparés par des virgules.'), K.field('Domaine de recherche', dom)),
      h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('save'), 'Enregistrer'))), null, 'network'));
      // ---------------------------------------------------------- certificat HTTPS
      const crt = h('textarea', { class: 'input mono-sm', rows: 5, spellcheck: 'false', 'aria-label': 'Certificat (PEM)' });
      const key = h('textarea', { class: 'input mono-sm', rows: 5, spellcheck: 'false', 'aria-label': 'Clé privée (PEM)' });
      el.append(K.card('Certificat HTTPS', h('div', { class: 'form' },
        K.summary([['Sujet', cert.subject], ['Émetteur', cert.self_signed ? h('span', {}, cert.issuer, ' ', K.pill('autosigné', 'off')) : cert.issuer],
          ['Validité', cert.not_after ? K.t('du {a} au {b}', { a: K.date(cert.not_before), b: K.date(cert.not_after) }) : '—'],
          ['Noms', (cert.names || []).join(', ')], ['Empreinte SHA-256', h('span', { class: 'mono-sm wrap' }, cert.sha256 || '—')]]),
        K.advanced('Importer un certificat', h('div', { class: 'form' }, K.field('Certificat et chaîne (PEM)', crt), K.field('Clé privée (PEM, sans phrase de passe)', key),
          h('div', { class: 'btn-row' }, K.btn('Importer', async () => {
            const totp = await K.askTotp('Importer un certificat', 'Ce certificat identifie l\'appliance auprès des navigateurs, des agents et du plugin.');
            if (totp === null) return;
            await K.put('/api/v1/system/tls', { totp, certificate: crt.value, key: key.value });
            K.toast('Certificat importé : le service redémarre, recharger la page.', 'ok', 9000);
          }, 'btn-primary', {}, 'upload')))),
        h('div', { class: 'btn-row' }, K.btn('Régénérer l\'autosigné', () => K.confirmDanger('Régénérer le certificat', 'Un nouveau certificat autosigné remplace le certificat actuel ; le navigateur et le plugin du vSphere Client devront accepter la nouvelle empreinte.', 'certificat', async (_n, totp) => {
          await K.post('/api/v1/system/tls/selfsigned', { totp });
          K.toast('Certificat régénéré : le service redémarre, recharger la page.', 'ok', 9000);
        }), '', {}, 'rotate-ccw'))), null, 'lock-keyhole'));
      // ---------------------------------------------------------- alimentation
      // travail en cours : le refus le nomme, puis une seconde confirmation (nouvelle preuve) l'interrompt
      const power = (action, titre, msg, forcer = false) => () => K.confirmDanger(titre, msg, s.hostname, async (_n, totp) => {
        try { await K.post('/api/v1/system/power', { action, totp: totp || null, forcer }); } catch (e) {
          if (forcer || e.status !== 409 || !(e.data && e.data.a_confirmer)) throw e;
          power(action, titre, e.detail, true)();
          return;
        }
        K.toast(action === 'reboot' ? 'Redémarrage dans quelques secondes.' : 'Arrêt dans quelques secondes.', 'ok', 9000);
      });
      el.append(K.card('Alimentation', h('div', { class: 'form' }, K.note('Pendant un travail en cours (sauvegarde, restauration, test…), une seconde confirmation est demandée : il serait interrompu.', 'info'),
        h('div', { class: 'btn-row' }, K.btn('Redémarrer', power('reboot', 'Redémarrer l\'appliance', 'L\'interface et les sauvegardes planifiées sont indisponibles pendant le redémarrage.'), '', {}, 'rotate-ccw'),
          K.btn('Éteindre', power('poweroff', 'Éteindre l\'appliance', 'Plus aucune sauvegarde ne tourne tant que la VM n\'est pas rallumée.'), 'btn-danger', {}, 'power'))), null, 'power'));
    }
  };

  /* ------------------------------------------------------------------ mises à jour */
  K.pages.updates = {
    title: 'Mises à jour',
    async render(el) {
      const s = await K.get('/api/v1/updates');
      const imm = !!s.immutable;
      K.immuable = imm;
      el.append(K.pageHead(null, imm ? 'Système immuable : le socle et kastel se mettent à jour par images signées, une image et un redémarrage à la fois (retour automatique à la version précédente si l\'image ne démarre pas saine).'
        : 'Mise à jour par l\'image Docker.'));
      const dispo = h('span', {}, '—');
      el.append(K.card('Version', h('div', { class: 'form' }, K.summary([['Version installée', 'kastel ' + s.version], ['Moteur de données', s.engine || '—'], ['Disponible', dispo],
        ['Notes de version', h('a', { href: s.releases, target: '_blank', rel: 'noopener' }, s.releases)]]),
      h('div', { class: 'btn-row' }, K.btn('Vérifier', async () => {
        const r = await K.post('/api/v1/updates/check', {});
        K.clear(dispo).append(r.latest ? (r.newer ? K.pill(K.t('version {v} disponible', { v: r.latest }), 'warn', 'circle-arrow-up') : K.pill(K.t('à jour ({v})', { v: r.latest }), 'ok')) : K.t(r.error || 'inconnue'));
      }, '', {}, 'refresh-cw'))), null, 'circle-arrow-up'));
      if (imm) {
        el.append(K.card('Mise à jour par image', h('div', { class: 'form' },
          K.note('L\'appliance est faite de deux images : le socle (Debian, noyau) et kastel. Elles se mettent à jour l\'une après l\'autre, signature de l\'éditeur vérifiée, depuis la page Système immuable (GitHub, miroir ou fichiers envoyés).', 'info'),
          h('div', { class: 'btn-row' }, h('a', { class: 'btn', href: '#/immuable' }, K.icon('lock'), 'Ouvrir Système immuable'))), null, 'cloud-download'));
        return;
      }
      if (s.container) {
        // image Docker : le conteneur ne se remplace pas lui-même, la nouvelle image est tirée par l'hôte
        el.append(K.card('Mise à jour par l\'image Docker', h('div', { class: 'form' },
          K.note('kastel tourne dans un conteneur : la mise à jour se fait en tirant la nouvelle image sur l\'hôte Docker, dans le dossier du docker-compose.yml. Les données (volume) sont conservées.', 'info'),
          h('pre', { class: 'pre' }, s.command)), null, 'cloud-download'));
      }
    }
  };

  /* ------------------------------------------------------------------ fichier de configuration (kastel-config) */
  async function download(url, init, fallbackName) {
    const res = await K.brut(url, init);
    const cd = res.headers.get('content-disposition') || '';
    const m = /filename="([^"]+)"/.exec(cd);
    const blob = await res.blob();
    const u = URL.createObjectURL(blob);
    const a = h('a', { href: u, download: m ? m[1] : fallbackName }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 5000);
  }
  const fmtVal = (v) => v === null || v === undefined ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v);

  K.pages.config = {
    title: 'Configuration',
    async render(el) {
      el.append(K.pageHead(null, 'Un seul fichier YAML ou JSON (format kastel-config, version 1) décrit toute l\'appliance : système, réseau, comptes, OIDC, vCenter, dépôts, SLA, affectations, plugin. Les secrets sont absents ou chiffrés par une phrase de passe.',
        [h('a', { class: 'btn', href: '/api/v1/config/schema', target: '_blank', rel: 'noopener' }, K.icon('file-json'), 'Schéma JSON')]));
      // ---------------------------------------------------------- export
      const fmt = K.select([['yaml', 'YAML'], ['json', 'JSON']], 'yaml');
      const pass = K.input({ type: 'password', autocomplete: 'new-password' });
      const pass2 = K.input({ type: 'password', autocomplete: 'new-password' });
      const comment = K.input({ maxlength: 500 });
      el.append(K.card('Exporter la configuration', h('div', { class: 'form' },
        h('div', { class: 'form-grid' }, K.field('Format', fmt), K.field('Commentaire (facultatif)', comment)),
        h('div', { class: 'form-grid' }, K.field('Phrase de passe des secrets (facultatif)', pass, 'Vide : fichier sans aucun secret. Sinon (12 caractères minimum) : mots de passe vCenter, phrases des dépôts, secrets TOTP et OIDC chiffrés (scrypt → AES-256-GCM).'),
          K.field('Confirmation', pass2)),
        h('div', { class: 'btn-row' }, K.btn('Exporter', async () => {
          if (pass.value !== pass2.value) { K.toast('Les phrases de passe diffèrent.', 'error'); return; }
          if (!pass.value && !comment.value.trim()) await download('/api/v1/config/export?format=' + fmt.value, null, 'kastel-config.' + fmt.value);
          else {
            // secrets dans le fichier (jetons kstore Administrateur compris) : ré-authentification en session interactive
            const totp = pass.value ? await K.askTotp('Exporter avec les secrets', 'Le fichier contiendra les secrets de l\'appliance (mots de passe vCenter, jetons des nœuds kstore…), chiffrés par la phrase de passe.') : '';
            if (totp === null) return;
            await download('/api/v1/config/export', { method: 'POST', headers: { 'Content-Type': 'application/json', ...K.ENTETES },
              body: JSON.stringify({ passphrase: pass.value || null, comment: comment.value.trim() || null, format: fmt.value, totp: totp || null }) }, 'kastel-config.' + fmt.value);
          }
          K.toast('Configuration exportée.', 'ok');
        }, 'btn-primary', {}, 'download'))), null, 'download'));
      // ---------------------------------------------------------- import : aperçu puis application
      const file = h('input', { type: 'file', class: 'input', accept: '.yaml,.yml,.json', 'aria-label': 'Fichier de configuration' });
      const text = h('textarea', { class: 'input mono-sm', rows: 12, spellcheck: 'false', 'aria-label': 'Contenu du fichier' });
      const ipass = K.input({ type: 'password', autocomplete: 'off' });
      const out = h('div');
      file.addEventListener('change', async () => { const f = file.files && file.files[0]; if (f) text.value = await f.text(); });
      const body = () => ({ text: text.value, passphrase: ipass.value || null });
      const preview = async () => {
        if (!text.value.trim()) { K.toast('Choisir un fichier ou coller son contenu.', 'error'); return; }
        K.clear(out).append(K.loading('Validation et calcul des différences…'));
        let r;
        try { r = await K.post('/api/v1/config/diff', body()); } catch (e) { K.clear(out).append(K.note(e.detail || e.message, 'danger')); return; }
        const sec = r.secrets || {};
        const secTxt = [sec.vcenters && sec.vcenters.length ? K.t('mots de passe vCenter : {l}', { l: sec.vcenters.join(', ') }) : null,
          sec.repositories && sec.repositories.length ? K.t('phrases de dépôt : {l}', { l: sec.repositories.join(', ') }) : null,
          sec.totp && sec.totp.length ? K.t('secrets TOTP : {l}', { l: sec.totp.join(', ') }) : null, sec.oidc ? K.t('secret du client OIDC') : null].filter(Boolean);
        K.add(K.clear(out),
          r.changes.length ? K.note(K.t('{n} changement(s). Une section absente du fichier n\'est pas touchée et aucun objet absent n\'est supprimé.', { n: r.changes.length }), 'info')
            : K.note('Aucun changement : l\'appliance correspond déjà au fichier.', 'ok'),
          secTxt.length ? K.note(K.t('Secrets déchiffrés : {l}', { l: secTxt.join(' ; ') }), 'info') : null,
          r.changes.length ? K.table([
            { label: 'Élément', render: (c) => h('span', { class: 'mono-sm' }, c.path) },
            { label: 'Actuel', render: (c) => h('span', { class: 'mono-sm wrap' }, fmtVal(c.before)) },
            { label: 'Après application', render: (c) => h('span', { class: 'mono-sm wrap' }, fmtVal(c.after)) },
          ], r.changes, { compact: true }) : null,
          r.changes.length ? h('div', { class: 'btn-row' }, K.btn('Appliquer…', apply, 'btn-primary', {}, 'play')) : null);
      };
      const apply = async () => {
        const totp = await K.askTotp('Appliquer la configuration', 'Les changements listés sont appliqués dans l\'ordre système → réseau → comptes → OIDC → vCenter → dépôts → SLA → affectations → plugin ; arrêt à la première erreur.');
        if (totp === null) return;
        const r = await K.post('/api/v1/config/apply', Object.assign(body(), { totp: totp || null }));
        K.add(K.clear(out), K.note(K.t('Configuration appliquée ({n} étape(s)).', { n: r.applied.length }), 'ok'),
          r.applied.length ? h('ul', { class: 'verif-steps' }, r.applied.map((x) => h('li', { class: 'ok' }, K.icon('circle-check'), h('span', {}, x), h('span')))) : null);
        K.toast('Configuration appliquée.', 'ok');
      };
      el.append(K.card('Importer un fichier', h('div', { class: 'form' },
        K.field('Fichier YAML ou JSON', file), K.field('ou contenu collé', text),
        K.field('Phrase de passe des secrets', ipass, 'Seulement si le fichier contient une section secrets.'),
        h('div', { class: 'btn-row' }, K.btn('Aperçu des différences', preview, '', {}, 'diff')), out), null, 'upload'));
    }
  };
})();
