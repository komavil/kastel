// SPDX-License-Identifier: AGPL-3.0-or-later
/* kastel — composants et écrans de kastel (JS vanilla, aucune dépendance externe), servis par l'appliance (CSP 'self').
   La barre du haut, le menu, la connexion, l'assistant de premier démarrage, Setup, les comptes et accès, la page Sécurité,
   les alertes par e-mail, les journaux, l'audit, le compte et À propos viennent de ksocle (/static/socle/), jamais recopiés
   ici ; $, $$, esc, t, textes, aLeRole, esc, socleAide, LANGUE, kyTheme aussi. Ici : DOM (K.h), icônes (sprite Lucide embarqué), traduction
   FR → EN par dictionnaire, client API, liste d'objets + panneau de détail, assistants pas à pas, confirmations
   destructives, suivi des sessions de l'appliance. Styles : styles.css et kastel.css, sous la classe racine « kastel ». */
/* global $, $$, t, textes, aLeRole, LANGUE, kyTheme, ICA, COQ, coquille, coqMenu, compteurNav, demanderReauthOidc, rafraichirEcran, sessionPerdue */
'use strict';

const K = window.K = { pages: {}, me: null, setup: {}, lang: LANGUE };

/* ================================================================== langue
   Méthode : les textes restent écrits en français dans le code ; K.t() les traduit à l'affichage avec le dictionnaire
   static/i18n/en.json indexé par le texte français (« exact ») et des motifs pour les phrases construites
   (« patterns », groupes repassés dans K.t). K.h l'applique à tous les textes et attributs lisibles : aucune page n'a
   à appeler K.t sauf pour textContent direct ou une phrase à variables (K.t('… {n} …', { n })). Langue choisie : ksocle. */
let DICO = null, MOTIFS = [], CACHE = new Map();
K.locale = () => (K.lang === 'en' ? 'en-GB' : 'fr-FR');
async function chargeDico() {
  if (DICO) return;
  const r = await fetch('/static/i18n/en.json', { credentials: 'same-origin' });
  const d = await r.json();
  DICO = d.exact || {};
  MOTIFS = (d.patterns || []).map(([src, out]) => { try { return [new RegExp('^(?:' + src + ')$'), out]; } catch (_) { return null; } }).filter(Boolean);
}
function traduit(c, prof) {
  if (Object.prototype.hasOwnProperty.call(DICO, c)) return DICO[c];
  if (prof > 3 || !/[A-Za-zÀ-ÿ]/.test(c)) return null;
  for (const [re, out] of MOTIFS) {
    const m = re.exec(c);
    if (m) return out.replace(/\{(\d+)\}/g, (_, i) => { const g = m[+i]; if (g === undefined) return ''; const t = traduit(g.trim(), prof + 1); return t === null ? g : g.replace(g.trim(), t); });
  }
  return null;
}
/* K.t(texte[, variables]) : traduction du texte français (inchangé en français ou si absent du dictionnaire). */
K.t = function (s, vars) {
  if (typeof s !== 'string') return s;
  let r = s;
  if (K.lang !== 'fr' && DICO && s) {
    if (CACHE.has(s)) r = CACHE.get(s);
    else {
      const c = s.trim();
      const t = c ? traduit(c, 0) : null;
      r = t === null ? s : s.replace(c, () => t);
      if (CACHE.size > 5000) CACHE.clear();
      CACHE.set(s, r);
    }
  }
  if (vars) r = r.replace(/\{(\w+)\}/g, (m, k) => (vars[k] === undefined ? m : String(vars[k])));
  return r;
};
/* ================================================================== DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
K.h = function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = K.t(v);
      else if (k === 'title' || k === 'aria-label' || k === 'placeholder' || k === 'alt') el.setAttribute(k, K.t(String(v)));
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'vars') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c)));
  }
  return el;
};
const h = K.h;
K.clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
/* Ajout d'enfants sans piège : tableaux aplatis, null/undefined/false ignorés (Element.append écrirait « null »). */
K.add = (el, ...kids) => { for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(typeof c === 'string' ? K.t(c) : String(c))); return el; };

/* Icône du sprite local : K.icon('hard-drive', 'ico-lg'). */
K.icon = function (name, cls) {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '/static/icons.svg#i-' + name);
  s.append(u);
  return s;
};

/* ================================================================== sections : icône, couleur, groupe */
/* Couleurs des icônes de section (palette du thème sombre ; valeurs foncées en clair, lues dans les variables CSS). */
K.SEC_VAR = { dashboard: '--c-dashboard', protect: '--c-shares', restore: '--c-snapshots', infra: '--c-disks',
  activity: '--c-volumes', system: '--c-system', danger: '--c-block' };
K.secHex = (sec) => getComputedStyle(document.querySelector('.kastel') || document.documentElement).getPropertyValue(K.SEC_VAR[sec] || K.SEC_VAR.dashboard).trim() || '#49afd9';
K.hexRgb = (hx) => { const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hx); return m ? [1, 2, 3].map((i) => parseInt(m[i], 16)).join(', ') : '73, 175, 217'; };
K.SECTIONS = [
  { key: 'dashboard', label: 'Tableau de bord', icon: 'layout-dashboard', group: 'Vue d\'ensemble', sec: 'dashboard' },
  { key: 'architecture', label: 'Architecture', icon: 'waypoints', group: 'Vue d\'ensemble', sec: 'dashboard' },
  // schéma de l'infrastructure de sauvegarde (0.6.2), le même que dans l'onglet Situation du plugin du vSphere Client :
  // onglet de l'entrée « Architecture » (le menu tient sans défilement à 1366×768)
  { key: 'infrastructure', label: 'Infrastructure de sauvegarde', icon: 'network', group: 'Vue d\'ensemble', sec: 'dashboard', parent: 'architecture' },
  { key: 'sessions', label: 'Sessions', icon: 'activity', group: 'Vue d\'ensemble', sec: 'activity' },
  // problèmes en cours et historique (acquitter : opérateur) ; envoi par e-mail : page Alertes de ksocle
  { key: 'problemes', label: 'Alertes en cours', icon: 'bell', group: 'Vue d\'ensemble', sec: 'activity' },
  { key: 'vms', label: 'Machines virtuelles', icon: 'monitor', group: 'Protection', sec: 'protect' },
  { key: 'shares', label: 'Partages de fichiers', icon: 'folder-tree', group: 'Protection', sec: 'protect' },
  { key: 'points', label: 'Points de restauration', icon: 'history', group: 'Protection', sec: 'protect' },
  // module Reprise (0.6.2) : une entrée de menu (le menu tient sans défilement à 1366×768), quatre onglets : vue par
  // dossier, niveaux de service, plans de reprise et les SLA (un niveau est un SLA tenu à jour par kastel)
  { key: 'reprise', label: 'Reprise', icon: 'life-buoy', group: 'Protection', sec: 'protect' },
  { key: 'slas', label: 'SLA', icon: 'calendar-clock', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'niveaux', label: 'Niveaux de service', icon: 'medal', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'plans', label: 'Plans de reprise', icon: 'list-ordered', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'horssite', label: 'Copie hors site', icon: 'earth', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'pca', label: 'Réplique PCA', icon: 'server', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'adresses', label: 'Adresses à la reprise', icon: 'route', group: 'Protection', sec: 'protect', parent: 'reprise' },
  // journaux SQL Server sauvegardés par kastel (0.6.4) : vue d'ensemble des VM concernées, onglet de la Reprise
  { key: 'sql', label: 'Journaux SQL', icon: 'database', group: 'Protection', sec: 'protect', parent: 'reprise' },
  // protection Active Directory (2026-12-28) : contrôleurs de domaine, journal continu, restauration fine, reprise de forêt ;
  // onglet de la Reprise, à côté des journaux SQL (le menu tient sans défilement à 1366×768)
  { key: 'ad', label: 'Active Directory', icon: 'users-round', group: 'Protection', sec: 'protect', parent: 'reprise' },
  { key: 'files', label: 'Recherche de fichiers', icon: 'search', group: 'Restauration', sec: 'restore' },
  { key: 'explore', label: 'Navigation des points', icon: 'folder-open', group: 'Restauration', sec: 'restore', operator: true },
  // Hyperviseurs : une entrée de menu (le menu tient sans défilement à 1366×768) ; un onglet par source
  { key: 'vcenters', label: 'Hyperviseurs', icon: 'server', group: 'Infrastructure', sec: 'infra' },
  { key: 'proxmox', label: 'Proxmox VE', icon: 'server', group: 'Infrastructure', sec: 'infra', parent: 'vcenters' },
  { key: 'hyperv', label: 'Hyper-V', icon: 'server', group: 'Infrastructure', sec: 'infra', parent: 'vcenters' },
  // identifiants invités par VM (0.6.4) : un compte par VM ou par groupe explicite de VM (liste : opérateur) ; onglet
  // de l'entrée « Hyperviseurs » (comptes envoyés dans les VM par les outils de l'hyperviseur ; menu sans défilement à 1366×768)
  { key: 'comptes-invites', label: 'Comptes invités', icon: 'key-round', group: 'Infrastructure', sec: 'infra', parent: 'vcenters', operator: true },
  { key: 'repositories', label: 'Dépôts', icon: 'database', group: 'Infrastructure', sec: 'infra' },
  // nœuds kstore (0.6.2) : onglet de l'entrée « Dépôts » (le menu tient sans défilement à 1366×768)
  { key: 'kstore', label: 'Nœuds kstore', icon: 'hard-drive', group: 'Infrastructure', sec: 'infra', parent: 'repositories' },
  // copie sur bandes LTO : bandothèques (iSCSI ou locales), cartouches, coffre ; onglet de l'entrée « Dépôts »
  { key: 'bandes', label: 'Bandothèques', icon: 'cassette-tape', group: 'Infrastructure', sec: 'infra', parent: 'repositories', operator: true },
  // Administration : pages propres à kastel, rangées parmi celles de ksocle (« avant » : entrée de ksocle qui suit)
  { key: 'plugin', label: 'Plugin vSphere Client', icon: 'puzzle', group: 'Administration', sec: 'system', admin: true, avant: 'setup' },
  { key: 'settings', label: 'Réglages', icon: 'settings', group: 'Administration', sec: 'system', admin: true, avant: 'setup' },
  { key: 'system', label: 'Système', icon: 'server-cog', group: 'Administration', sec: 'system', avant: 'security' },
  { key: 'updates', label: 'Mises à jour', icon: 'circle-arrow-up', group: 'Administration', sec: 'system', avant: 'security' },
  { key: 'config', label: 'Configuration', icon: 'archive', group: 'Administration', sec: 'system', admin: true, avant: 'alerts' },
  { key: 'appbackup', label: 'Sauvegarde de l\'application', icon: 'hard-drive-download', group: 'Administration', sec: 'system', admin: true, avant: 'alerts' },
  { key: 'ports', label: 'Ports', icon: 'ethernet-port', group: 'Infrastructure', sec: 'infra', socleMenu: true },
];
K.section = (key) => K.SECTIONS.find((s) => s.key === key) || K.SECTIONS[0];
/* Onglets d'une entrée de menu à plusieurs pages (Hyperviseurs : vCenter, Proxmox VE). */
K.HV_TABS = [['vcenters', 'vCenter'], ['proxmox', 'Proxmox VE'], ['hyperv', 'Hyper-V'], ['comptes-invites', 'Comptes invités']];
K.REPO_TABS = [['repositories', 'Dépôts'], ['kstore', 'Nœuds kstore'], ['bandes', 'Bandothèques']];
K.ARCHI_TABS = [['architecture', 'Architecture'], ['infrastructure', 'Infrastructure de sauvegarde']];
K.REPRISE_TABS = [['reprise', 'Vue d\'ensemble'], ['niveaux', 'Niveaux de service'], ['plans', 'Plans de reprise'], ['horssite', 'Copie hors site'], ['pca', 'Réplique PCA'], ['adresses', 'Adresses à la reprise'], ['sql', 'Journaux SQL'], ['ad', 'Active Directory'], ['slas', 'SLA']];
K.tabs = (items, active) => h('div', { class: 'chips', role: 'tablist', style: 'display:inline-flex;margin-bottom:14px' },
  items.filter(([key]) => !K.SECTIONS.some((x) => x.key === key) || K.visible(K.section(key))).map(([key, label]) => h('a', { class: 'chip' + (key === active ? ' on' : ''), href: '#/' + key, role: 'tab', 'aria-selected': key === active ? 'true' : 'false' }, label)));
/* Onglets dans une fenêtre (formulaire dense) : K.panes([[clé, libellé, contenu, icône]], clé active) → élément ;
   onglets ARIA au clavier (flèches gauche / droite), tous les panneaux restent dans le formulaire (valeurs gardées). */
K.panes = function (items, active) {
  let cur = active || items[0][0];
  const bar = h('div', { class: 'chips panes-bar', role: 'tablist' });
  const box = h('div', { class: 'panes' }, bar);
  const tabs = [], panels = [];
  const show = (k, focus) => {
    cur = k;
    tabs.forEach((t) => { const on = t.dataset.k === k; t.classList.toggle('on', on); t.setAttribute('aria-selected', on ? 'true' : 'false'); t.tabIndex = on ? 0 : -1; if (on && focus) t.focus(); });
    panels.forEach((p) => { p.hidden = p.dataset.k !== k; });
  };
  items.forEach(([k, label, body, icon], i) => {
    const id = 'pane-' + Math.random().toString(36).slice(2, 9);
    const t = h('button', { type: 'button', class: 'chip', role: 'tab', id: id + '-t', 'aria-controls': id, dataset: { k },
      onclick: () => show(k),
      onkeydown: (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        e.preventDefault();
        show(items[(i + (e.key === 'ArrowRight' ? 1 : items.length - 1)) % items.length][0], true);
      } }, icon ? K.icon(icon) : null, label);
    const p = h('div', { class: 'pane form', role: 'tabpanel', id, 'aria-labelledby': id + '-t', dataset: { k } }, body);
    tabs.push(t); panels.push(p); bar.append(t); box.append(p);
  });
  show(cur);
  box.show = show;
  return box;
};
K.visible = (s) => !((s.admin && !K.can('admin')) || (s.operator && !K.can('operator')));
/* Couleur d'un élément (tuile d'objet, élément de menu) = couleur d'une section. */
K.tone = function (el, sec, prefix = '--t') {
  const hx = K.secHex(sec);
  el.style.setProperty(prefix, hx);
  el.style.setProperty(prefix + '-rgb', K.hexRgb(hx));
  return el;
};
K.tile = (icon, sec, cls) => { const t = h('span', { class: 'otile' + (cls ? ' ' + cls : '') }, K.icon(icon)); if (sec) K.tone(t, sec); return t; };

/* ================================================================== formats */
/* Nombre décimal selon la langue (virgule en français, point en anglais). */
K.num = (n, d = 0) => Number(n).toFixed(d).replace('.', K.lang === 'fr' ? ',' : '.');
K.UNITS = { fr: ['o', 'Kio', 'Mio', 'Gio', 'Tio', 'Pio'], en: ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] };
K.bytes = function (n) {
  if (n === null || n === undefined || isNaN(n)) return '—';
  const u = K.UNITS[K.lang] || K.UNITS.fr; let i = 0; n = Number(n);
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return K.num(n, i ? (n < 10 ? 2 : 1) : 0) + ' ' + u[i];
};
K.gib = (n) => (n === null || n === undefined) ? '—' : K.num(n / 2 ** 30, 1) + ' ' + K.UNITS[K.lang === 'en' ? 'en' : 'fr'][3];
K.date = function (ts) {
  if (!ts) return '—';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  if (isNaN(d)) return String(ts);
  return d.toLocaleString(K.locale(), { timeZone: 'Europe/Paris', dateStyle: 'short', timeStyle: 'medium' });
};
K.ago = function (ts) {
  if (!ts) return '—';
  const t = typeof ts === 'number' ? ts * 1000 : Date.parse(ts);
  const s = Math.round((Date.now() - t) / 1000);
  if (isNaN(s)) return '—';
  const rtf = new Intl.RelativeTimeFormat(K.lang, { numeric: 'auto', style: 'short' });
  if (s < 60) return K.lang === 'fr' ? 'à l\'instant' : 'just now';
  if (s < 3600) return rtf.format(-Math.floor(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.floor(s / 3600), 'hour');
  return rtf.format(-Math.floor(s / 86400), 'day');
};
K.gmtTs = function (stamp) {
  const m = /^(\d{4})\.(\d{2})\.(\d{2})-(\d{2})\.(\d{2})\.(\d{2})$/.exec(stamp || '');
  return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000 : null;
};
K.gmt = (stamp) => { const t = K.gmtTs(stamp); return t ? K.date(t) : (stamp || '—'); };
K.duree = function (s) {
  s = Math.floor(s || 0); const j = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60);
  return (j ? j + (K.lang === 'fr' ? ' j ' : ' d ') : '') + hh + ' h ' + String(mm).padStart(2, '0');
};
K.pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
/* « 3 changements » : règles de pluriel de la langue (Intl.PluralRules : 0 et 1 au singulier en français, 1 seul en
   anglais) ; en anglais le nom est traduit (pluriel irrégulier pris dans le dictionnaire, sinon + s). */
K.plural = function (n, one, many) {
  const un = new Intl.PluralRules(K.lang).select(n) === 'one';
  if (K.lang === 'fr') return n + ' ' + (un ? one : (many || one + 's'));
  const frPl = many || one + 's';
  const pl = DICO && Object.prototype.hasOwnProperty.call(DICO, frPl) ? DICO[frPl] : K.t(one) + 's';
  return n + ' ' + (un ? K.t(one) : pl);
};
K.short = (byid) => (byid || '').replace('/dev/disk/by-id/', '');

/* ================================================================== API */
/* Erreur d'API : le détail renvoyé par le serveur (français) est traduit à la construction (dictionnaire des
   messages serveur, tools/i18n/en-server.tsv) ; contrôlé par tools/i18n-check.py. */
class ApiError extends Error { constructor(status, detail, data) { const t = typeof detail === 'string' ? K.t(detail) : detail; super(t); this.status = status; this.detail = t; this.data = data || null; } }
K.ApiError = ApiError;
function detailText(d) {
  if (d === null || d === undefined) return '';
  if (typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map((x) => (x.loc ? x.loc.join('.') + ' : ' : '') + (x.msg || JSON.stringify(x))).join(' ; ');
  if (typeof d === 'object') return d.message || JSON.stringify(d);
  return String(d);
}
/* En-tête exigé de toute écriture faite avec la session du navigateur. */
K.ENTETES = { 'X-Requested-With': 'kastel' };
K.api = async function api(method, url, body, opts = {}) {
  const headers = { Accept: 'application/json', 'X-Langue': K.lang };
  const init = { method, credentials: 'same-origin', headers };
  if (opts.headers) Object.assign(headers, opts.headers);       // ex. X-Setup-Token (assistant de premier démarrage)
  if (method !== 'GET' && method !== 'HEAD') {
    Object.assign(headers, K.ENTETES);
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  }
  let r;
  try { r = await fetch(url, init); } catch (e) { throw new ApiError(0, 'serveur injoignable : ' + e.message); }
  let data = null;
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('json')) { try { data = await r.json(); } catch (_) { data = null; } } else if (opts.text) { data = await r.text(); }
  if (!r.ok) {
    const d = detailText(data && data.detail !== undefined ? data.detail : data) || ('HTTP ' + r.status);
    const cle = data && data.key;
    if (r.status === 401 && cle === 'auth.reauth_oidc' && !opts.rejoue) {     // confirmation chez le fournisseur, puis geste rejoué
      if (!await demanderReauthOidc()) throw new ApiError(401, 'action annulée', data);
      return K.api(method, url, body, { ...opts, rejoue: true });
    }
    if (r.status === 401 && (cle === 'auth.requis' || !cle) && !opts.publique) sessionPerdue();
    throw new ApiError(r.status, d, data);   // data : corps complet (ex. 409 d'un nœud kstore : empreinte du pair)
  }
  return data;
};
/* Corps ou réponse bruts (fichier envoyé ou reçu) : réponse fetch, avec la même confirmation OIDC que K.api. */
K.brut = async function (url, init = {}, rejoue = false) {
  const res = await fetch(url, { credentials: 'same-origin', ...init, headers: { 'X-Langue': K.lang, ...K.ENTETES, ...(init.headers || {}) } });
  if (res.ok) return res;
  let d = null; try { d = await res.json(); } catch (_) { d = null; }
  if (res.status === 401 && d && d.key === 'auth.reauth_oidc' && !rejoue && await demanderReauthOidc()) return K.brut(url, init, true);
  throw new ApiError(res.status, detailText(d && d.detail) || ('HTTP ' + res.status), d);
};
K.get = (u) => K.api('GET', u);
K.post = (u, b) => K.api('POST', u, b === undefined ? {} : b);
K.put = (u, b) => K.api('PUT', u, b);
K.del = (u) => K.api('DELETE', u);
K.can = (role) => aLeRole(role);

/* ================================================================== toasts */
K.toast = function (msg, kind = 'info', ms = 5000, action) {
  let box = document.getElementById('k-toasts');
  if (!box) { box = h('div', { id: 'k-toasts', class: 'toasts', 'aria-live': 'polite' }); K.fenetres().append(box); }
  const ico = { ok: 'circle-check', error: 'circle-x', warn: 'triangle-alert', info: 'info' }[kind] || 'info';
  const t = h('div', { class: 'toast toast-' + kind, role: 'status' }, K.icon(ico),
    h('div', { class: 't-body' }, msg, action ? h('div', { class: 't-act' }, h('button', { class: 'btn btn-sm', type: 'button',
      onclick: () => { t.remove(); action.run(); } }, action.label)) : null));
  box.append(t);
  setTimeout(() => t.classList.add('out'), ms);
  setTimeout(() => t.remove(), ms + 400);
};
K.err = (e) => K.toast(e && (e.detail || e.message) ? (e.detail || e.message) : String(e), 'error', 9000);

/* ================================================================== modale */
/* Fenêtres et messages : hors de la page, sous la classe racine des styles de kastel. */
K.fenetres = function () {
  let z = document.getElementById('k-fenetres');
  if (!z) { z = h('div', { id: 'k-fenetres', class: 'kastel' }); document.body.append(z); }
  return z;
};
K.modal = function (title, body, buttons = [], opts = {}) {
  const back = h('div', { class: 'modal-back' + (opts.sticky ? ' sticky' : '') });
  const close = () => {
    back.remove(); document.removeEventListener('keydown', onKey);
    if (opts.trap && opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
    if (opts.onClose) opts.onClose();
  };
  /* Échap et Tab : seulement la fenêtre du dessus (fenêtre ouverte depuis une autre) ; opts.trap : focus gardé dans la
     fenêtre (Tab / Maj+Tab bouclent), rendu à l'élément d'origine à la fermeture. */
  const opener = document.activeElement;
  const onKey = (e) => {
    const all = document.querySelectorAll('.modal-back');
    if (all[all.length - 1] !== back) return;
    if (e.key === 'Escape' && !opts.sticky) { e.preventDefault(); close(); return; }
    if (e.key === 'Tab' && opts.trap) {
      const f = [...box.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')]
        .filter((x) => x.offsetParent !== null);
      if (!f.length) { e.preventDefault(); box.focus(); return; }
      const i = f.indexOf(document.activeElement);
      if (e.shiftKey && (i <= 0)) { e.preventDefault(); f[f.length - 1].focus(); } else if (!e.shiftKey && (i === -1 || i === f.length - 1)) { e.preventDefault(); f[0].focus(); }
    }
  };
  const foot = h('div', { class: 'modal-foot' });
  for (const b of buttons) {
    foot.append(h('button', {
      class: 'btn ' + (b.kind || '') + (b.left ? ' left' : ''), type: 'button', onclick: async (ev) => {
        if (b.action) {
          const btn = ev.currentTarget; btn.disabled = true;
          try { const keep = await b.action(close, btn); if (keep !== true && b.close !== false) close(); } catch (e) { K.err(e); } finally { btn.disabled = false; }
        } else close();
      }
    }, b.icon ? K.icon(b.icon) : null, b.label));
  }
  const icon = opts.icon ? K.tile(opts.icon, opts.tone || document.body.dataset.section) : null;
  const box = h('div', { class: 'modal ' + (opts.wide ? 'modal-wide' : '') + (opts.cls ? ' ' + opts.cls : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title,
    'aria-describedby': opts.describedby, tabindex: opts.trap ? '-1' : null },
    h('div', { class: 'modal-head' }, icon, h('h2', { text: title }),
      opts.sticky ? null : h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer', onclick: close }, K.icon('x'))),
    opts.raw ? body : h('div', { class: 'modal-body' }, body), buttons.length ? foot : null);
  back.append(box);
  back.addEventListener('mousedown', (e) => { if (e.target === back && !opts.sticky) close(); });
  K.fenetres().append(back);
  document.addEventListener('keydown', onKey);
  const first = box.querySelector('.modal-body input:not([type=checkbox]):not([type=radio]):not([disabled]), .modal-body select, .modal-body textarea, .wiz-main input:not([type=checkbox]):not([type=radio]):not([disabled])');
  if (first && !opts.noFocus) setTimeout(() => first.focus(), 40);
  else if (opts.trap) setTimeout(() => box.focus(), 40);   // aucun bouton favorisé (fenêtre d'accord : refuser et accepter à égalité)
  return { close, box, foot };
};

/* ================================================================== formulaires */
K.field = function (label, input, hint) {
  return h('label', { class: 'field' }, h('span', { class: 'field-label' }, label), input, hint ? h('span', { class: 'field-hint' }, hint) : null);
};
K.input = (attrs = {}) => h('input', Object.assign({ type: 'text', class: 'input' }, attrs));
K.select = function (options, value, attrs = {}) {
  const s = h('select', Object.assign({ class: 'input' }, attrs));
  for (const o of options) {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    s.append(h('option', { value: v, selected: String(v) === String(value) }, l));
  }
  return s;
};
K.check = (label, checked, attrs = {}, hint) => {
  const i = h('input', Object.assign({ type: 'checkbox', checked }, attrs));
  return { el: h('label', { class: 'check' }, i, h('span', {}, label, hint ? h('span', { class: 'hint' }, hint) : null)), input: i };
};
K.radios = function (name, options, value) {
  const wrap = h('div', { class: 'radios' });
  for (const [v, l] of options) {
    wrap.append(h('label', { class: 'check' }, h('input', { type: 'radio', name, value: v, checked: v === value }), h('span', {}, l)));
  }
  wrap.val = () => { const c = wrap.querySelector('input:checked'); return c ? c.value : null; };
  return wrap;
};
/* Choix en cartes : [{value, icon, title, text, tone, disabled}] → élément avec .val() et onchange. */
K.choices = function (items, value, onchange) {
  const wrap = h('div', { class: 'choices', role: 'radiogroup' });
  let cur = value;
  const draw = () => wrap.querySelectorAll('.choice').forEach((b) => { b.classList.toggle('on', b.dataset.v === String(cur)); b.setAttribute('aria-checked', b.dataset.v === String(cur)); });
  for (const it of items) {
    wrap.append(h('button', { type: 'button', class: 'choice', role: 'radio', dataset: { v: it.value }, disabled: !!it.disabled,
      onclick: () => { cur = it.value; draw(); if (onchange) onchange(cur); } },
    it.icon ? K.tile(it.icon, it.tone) : null, h('div', {}, h('b', {}, it.title), it.text ? h('span', {}, it.text) : null)));
  }
  draw();
  wrap.val = () => cur;
  return wrap;
};
/* Options avancées repliées par défaut. */
K.advanced = (title, ...kids) => h('details', { class: 'adv' }, h('summary', {}, K.icon('chevron-right', 'chev'), K.icon('sliders-horizontal'), title || 'Options avancées'),
  h('div', { class: 'adv-body' }, kids));
K.lines = (txt) => String(txt || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
K.form = (...rows) => h('div', { class: 'form' }, rows);
K.row = (...cells) => h('div', { class: 'form-row' }, cells);
K.note = (txt, kind = 'info') => h('div', { class: 'note note-' + kind },
  K.icon({ warn: 'triangle-alert', ok: 'circle-check', danger: 'circle-x' }[kind] || 'info'), h('div', { class: 'note-body' }, txt));

/* ================================================================== éléments d'affichage */
K.table = function (cols, rows, opts = {}) {
  rows = rows || [];   // données absentes (ex. script d'une version précédente resté en cache) : tableau vide, pas d'erreur
  const t = h('table', { class: 'tbl' + (opts.compact ? ' tbl-compact' : '') });
  t.append(h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.cls || '' }, c.label)))));
  const tb = h('tbody');
  if (!rows.length) tb.append(h('tr', {}, h('td', { colspan: cols.length, class: 'vide' }, opts.empty || 'Aucun élément.')));
  for (const r of rows) {
    const tr = h('tr');
    for (const c of cols) {
      const v = c.render ? c.render(r) : r[c.key];
      tr.append(h('td', { class: c.cls || '' }, v === undefined || v === null || v === '' ? '—' : v));
    }
    tb.append(tr);
  }
  t.append(tb);
  return h('div', { class: 'tbl-wrap' }, t);
};
K.card = (title, body, actions, icon) => h('section', { class: 'card' },
  h('div', { class: 'card-head' }, icon ? K.icon(icon) : null, h('h3', { class: 'card-title' }, title), actions ? h('div', { class: 'card-actions' }, actions) : null),
  h('div', { class: 'card-body' }, body));
/* Bouton : K.btn(libellé, action, classes, attributs, icône). L'action asynchrone désactive le bouton pendant son exécution. */
K.btn = (label, onclick, kind = '', attrs = {}, icon) => h('button', Object.assign({ class: 'btn ' + kind, type: 'button', onclick: async (e) => {
  const b = e.currentTarget; b.disabled = true; try { await onclick(e); } catch (er) { K.err(er); } finally { b.disabled = false; }
} }, attrs), icon ? K.icon(icon) : null, label);
K.dot = (state) => h('span', { class: 'dot dot-' + (state === 'ok' || state === 'active' || state === true ? 'ok' : state === 'warn' ? 'warn' : state === 'info' ? 'info' : state === 'off' || state === 'inactive' ? 'off' : 'ko') });
K.badge = (txt, kind = '') => h('span', { class: 'badge ' + (kind ? 'badge-' + kind : '') }, txt);
/* Pastille d'état avec icône : kind = ok | warn | danger | info | off | acc | pending. */
K.pill = function (txt, kind = 'off', icon) {
  const ico = icon === false ? null : (icon || { ok: 'circle-check', warn: 'triangle-alert', danger: 'circle-x', info: 'info', off: 'circle-minus', pending: 'clock', acc: 'circle-dot' }[kind]);
  return h('span', { class: 'pill pill-' + kind }, ico ? K.icon(ico) : null, txt);
};
K.bar = function (p, kind) {
  p = Math.max(0, Math.min(100, Math.round(p || 0)));
  const k = kind || (p >= 90 ? 'danger' : p >= 80 ? 'warn' : 'ok');
  const fill = h('span', { class: 'bar-fill bar-' + k }); fill.style.width = p + '%';
  return h('span', { class: 'bar', role: 'meter', 'aria-valuenow': p, 'aria-valuemin': 0, 'aria-valuemax': 100 }, fill);
};
/* Jauge circulaire SVG (capacité). */
K.gauge = function (p, label, sub, opts = {}) {
  p = Math.max(0, Math.min(100, Math.round(p || 0)));
  const r = 52, c = 2 * Math.PI * r;
  const svg = document.createElementNS(SVGNS, 'svg'); svg.setAttribute('viewBox', '0 0 132 132');
  const tr = document.createElementNS(SVGNS, 'circle'); tr.setAttribute('class', 'g-track');
  const v = document.createElementNS(SVGNS, 'circle'); v.setAttribute('class', 'g-val');
  for (const x of [tr, v]) { x.setAttribute('cx', 66); x.setAttribute('cy', 66); x.setAttribute('r', r); }
  v.setAttribute('stroke', p >= 90 ? '#c9705f' : p >= 80 ? '#e8b04f' : (opts.color || '#4fc0a7'));
  v.setAttribute('stroke-dasharray', c.toFixed(1));
  v.setAttribute('stroke-dashoffset', c.toFixed(1));
  requestAnimationFrame(() => requestAnimationFrame(() => v.setAttribute('stroke-dashoffset', (c * (1 - p / 100)).toFixed(1))));
  svg.append(tr, v);
  return h('div', { class: 'gauge' + (opts.small ? ' gauge-sm' : ''), role: 'meter', 'aria-valuenow': p, 'aria-label': label || 'occupation' },
    svg, h('div', { class: 'g-lbl' }, h('span', { class: 'g-pct' }, label !== undefined ? label : p + ' %'), sub ? h('span', { class: 'g-sub' }, sub) : null));
};
K.loading = (txt) => h('div', { class: 'loading' }, h('span', { class: 'spin' }), txt || 'Chargement…');
K.kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v)]));
/* État vide soigné : icône, titre, texte, actions. */
K.empty = (icon, title, text, actions, small) => h('div', { class: 'empty' + (small ? ' empty-sm' : '') },
  h('div', { class: 'empty-ico' }, K.icon(icon)), h('h3', {}, title), text ? h('p', {}, text) : null,
  actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'btn-row' }, actions) : null);
K.summary = (rows) => h('dl', { class: 'summary' }, rows.filter(Boolean).map(([k, v]) => h('div', { class: 'sum-row' }, h('dt', {}, k), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v))));
K.rel = (icon, main, sub, href) => h(href ? 'a' : 'div', { class: 'rel', href }, K.icon(icon), h('div', { class: 'r-main' }, main, sub ? h('div', { class: 'r-sub' }, sub) : null),
  href ? K.icon('chevron-right', 'ico-sm') : null);
K.dsection = (title, icon, ...kids) => h('div', { class: 'detail-section' }, h('h4', {}, icon ? K.icon(icon) : null, title), kids);

/* ================================================================== en-tête de page (identité de la section) */
K.pageHead = function (title, sub, actions, opts = {}) {
  const s = K.section(K.cur);
  const head = h('header', { class: 'ph' },
    h('div', { class: 'ph-icon' }, K.icon(opts.icon || s.icon)),
    h('div', { class: 'ph-txt' },
      h('nav', { class: 'crumbs', 'aria-label': 'Fil d\'Ariane' }, h('a', { href: '#/dashboard' }, 'kastel'), K.icon('chevron-right'),
        h('span', {}, s.group), K.icon('chevron-right'), h('span', { class: 'here' }, s.label),
        (opts.crumbs || []).map((c) => [K.icon('chevron-right'), h('span', {}, c)])),
      h('h1', {}, title || s.label), sub ? h('div', { class: 'sub' }, sub) : null),
    actions && [].concat(actions).filter(Boolean).length ? h('div', { class: 'ph-actions' }, actions) : null,
    // bandeau de chiffres clés : libellé au-dessus, valeur en dessous (l'icône n'est plus affichée)
    opts.stats && opts.stats.length ? h('div', { class: 'ph-stats' }, opts.stats.filter(Boolean).map(([, val, lbl]) =>
      h('span', { class: 'stat-chip' }, h('span', { class: 's-lbl' }, lbl), h('b', {}, val)))) : null);
  return head;
};

/* ================================================================== liste d'objets + panneau de détail
   K.master(el, { groups: [{ key, title, icon, items, cols, id(item), row(item) → { icon, tone, name, sub, cols: [[k, v]], end: [..],
   deleted }, empty: node, actions: [..] }], detail(item, group) → { icon, tone, title, sub, status, body, actions },
   search: true, filters: [{ key, label, icon, test(item, group) }], tools: [..] })
   La sélection est gardée dans l'URL (« sel=<groupe>:<id> »). */
K.master = function (el, o) {
  const q = K.params().q;
  let filtre = q.get('f') || 'all', texte = '';
  let sel = q.get('sel') || '';
  const split = h('div', { class: 'split' });
  const list = h('div', { class: 'olist' });
  const pane = h('aside', { class: 'detail-wrap' });
  split.append(list, pane);
  const setUrl = () => {
    const { path, q: qq } = K.params();
    if (sel) qq.set('sel', sel); else qq.delete('sel');
    if (filtre !== 'all') qq.set('f', filtre); else qq.delete('f');
    const s = qq.toString();
    history.replaceState(null, '', '#/' + path + (s ? '?' + s : ''));
  };
  const findSel = () => {
    if (!sel) return null;
    const i = sel.indexOf(':'); const gk = sel.slice(0, i), id = sel.slice(i + 1);
    const g = o.groups.find((x) => x.key === gk);
    const it = g && g.items.find((x) => String(g.id(x)) === id);
    return it ? { g, it } : null;
  };
  const drawDetail = () => {
    K.clear(pane);
    const f = findSel();
    split.classList.toggle('has-detail', !!f);
    list.querySelectorAll('.orow').forEach((r) => r.classList.toggle('sel', r.dataset.sel === sel));
    if (!f) return;
    const d = o.detail(f.it, f.g);
    const tile = K.tile(d.icon, d.tone, 'otile-lg');
    pane.append(h('section', { class: 'detail', 'aria-label': 'Détail' },
      h('div', { class: 'detail-head' }, tile, h('div', { class: 'dh-txt' }, h('h2', {}, d.title), d.sub ? h('div', { class: 'dh-sub' }, d.sub) : null,
        d.status ? h('div', { class: 'btn-row' }, d.status) : null),
      h('button', { class: 'modal-x', type: 'button', 'aria-label': 'Fermer le détail', onclick: () => { sel = ''; setUrl(); drawDetail(); } }, K.icon('x'))),
      h('div', { class: 'detail-body' }, d.body),
      d.actions && [].concat(d.actions).filter(Boolean).length ? h('div', { class: 'detail-foot' }, d.actions) : null));
  };
  const match = (it, g) => {
    if (filtre !== 'all') { const f = (o.filters || []).find((x) => x.key === filtre); if (f && !f.test(it, g)) return false; }
    if (texte) return JSON.stringify(it).toLowerCase().includes(texte);
    return true;
  };
  const drawList = () => {
    K.clear(list);
    for (const g of o.groups) {
      const items = g.items.filter((it) => match(it, g));
      if (g.hideIfEmpty && !g.items.length) continue;
      const lignes = items.map((it) => [it, g.row(it)]);
      const box = h('section', { class: 'ogroup', vars: { '--cols': String(g.cols || Math.max(1, ...lignes.map(([, r]) => (r.cols || []).length))) } });
      box.append(h('div', { class: 'ogroup-head' }, K.icon(g.icon), h('h3', {}, g.title, h('span', { class: 'count' }, '(' + items.length + (items.length !== g.items.length ? '/' + g.items.length : '') + ')')),
        g.actions ? h('div', { class: 'btn-row' }, g.actions) : null));
      if (!g.items.length) box.append(g.empty || K.empty(g.icon, 'Aucun élément', '', null, true));
      else if (!items.length) box.append(K.empty('search', 'Aucun résultat', 'Aucun élément ne correspond au filtre.', null, true));
      for (const [it, r] of lignes) {
        const key = g.key + ':' + g.id(it);
        const row = h('div', { class: 'orow' + (r.deleted ? ' deleted' : ''), tabindex: 0, role: 'button', dataset: { sel: key },
          onclick: () => { sel = sel === key ? '' : key; setUrl(); drawDetail(); },
          onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); row.click(); } } },
        K.tile(r.icon, r.tone),
        h('div', { class: 'o-main' }, h('div', { class: 'o-name', title: r.name }, r.name), r.sub ? h('div', { class: 'o-sub', title: typeof r.sub === 'string' ? r.sub : '' }, r.sub) : null),
        (r.cols || []).map(([k, v]) => h('div', { class: 'o-col' }, h('span', { class: 'k' }, k), h('span', { class: 'v' + (typeof v === 'string' && K.t(v).length <= 12 ? ' court' : '') }, v === null || v === undefined || v === '' ? '—' : v))),
        h('div', { class: 'o-end' }, r.end || []), K.icon('chevron-right', 'chev'));
        box.append(row);
      }
      list.append(box);
    }
    drawDetail();
  };
  if (o.search !== false || (o.filters && o.filters.length) || o.tools) {
    const tb = h('div', { class: 'toolbar' });
    if (o.search !== false) {
      const inp = K.input({ type: 'search', 'aria-label': 'Filtrer la liste', title: 'Filtrer la liste' });
      inp.addEventListener('input', () => { texte = inp.value.trim().toLowerCase(); drawList(); });
      tb.append(h('div', { class: 'search' }, K.icon('search'), inp));
    }
    if (o.filters && o.filters.length) {
      const all = [{ key: 'all', label: 'Tout', icon: 'list' }].concat(o.filters);
      const chips = h('div', { class: 'chips' }, all.map((f) => {
        const n = f.key === 'all' ? o.groups.reduce((a, g) => a + g.items.length, 0) : o.groups.reduce((a, g) => a + g.items.filter((it) => f.test(it, g)).length, 0);
        return h('button', { type: 'button', class: 'chip' + (filtre === f.key ? ' on' : ''), dataset: { k: f.key },
          onclick: (e) => { filtre = f.key; chips.querySelectorAll('.chip').forEach((c) => c.classList.toggle('on', c === e.currentTarget)); setUrl(); drawList(); } },
        f.icon ? K.icon(f.icon) : null, f.label, h('span', { class: 'n' }, String(n)));
      }));
      tb.append(chips);
    }
    K.add(tb, h('div', { class: 'tb-spacer' }), o.tools || []);
    el.append(tb);
  }
  el.append(split);
  drawList();
  return { redraw: drawList };
};

/* ================================================================== assistant pas à pas
   K.wizard({ title, icon, tone, steps: [{ title, lead, render(ctx) → node, collect(ctx) → message d'erreur | undefined }],
   finish: [{ label, kind, icon, action(ctx) }] }) — le dernier pas est en général un récapitulatif. */
K.wizard = function (o) {
  const ctx = o.ctx || {};
  let i = 0;
  // pas sautés selon le contexte (skip(ctx) vrai) : ex. assistant HA, rôle « témoin » sans réseau ni disque
  const vis = () => o.steps.filter((s) => !s.skip || !s.skip(ctx));
  const steps = h('ol', { class: 'wiz-steps' });
  const main = h('div', { class: 'wiz-main' });
  const body = h('div', { class: 'wiz' }, steps, main);
  const btnPrev = h('button', { class: 'btn', type: 'button' }, K.icon('chevron-left'), 'Précédent');
  const btnNext = h('button', { class: 'btn btn-primary', type: 'button' }, 'Suivant', K.icon('chevron-right'));
  const finBtns = (o.finish || []).map((f) => h('button', { class: 'btn ' + (f.kind || 'btn-primary'), type: 'button' }, f.icon ? K.icon(f.icon) : null, f.label));
  const m = K.modal(o.title, body, [], { wide: true, raw: true, icon: o.icon, tone: o.tone, noFocus: true });
  const foot = h('div', { class: 'modal-foot' }, h('button', { class: 'btn btn-ghost left', type: 'button', onclick: () => m.close() }, 'Annuler'), btnPrev, btnNext, finBtns);
  m.box.append(foot);
  const draw = () => {
    K.add(K.clear(steps), vis().map((s, k) => h('li', { class: 'wiz-step' + (k === i ? ' cur' : k < i ? ' done' : '') },
      h('span', { class: 'n' }, k < i ? K.icon('check') : String(k + 1)), h('span', { class: 't' }, s.title))));
    const s = vis()[i];
    K.add(K.clear(main), h('h3', {}, s.title), s.lead ? h('p', { class: 'wiz-lead' }, s.lead) : null, s.render(ctx));
    btnPrev.hidden = i === 0;
    const last = i === vis().length - 1;
    btnNext.hidden = last;
    finBtns.forEach((b) => { b.hidden = !last; });
    const first = main.querySelector('input:not([type=checkbox]):not([type=radio]):not([disabled]), select, textarea');
    if (first) setTimeout(() => first.focus(), 30);
  };
  const collect = async () => {
    const s = vis()[i];
    if (!s.collect) return true;
    try {
      const err = await s.collect(ctx);
      if (err) { K.toast(err, 'error'); return false; }
    } catch (e) { K.err(e); return false; }
    return true;
  };
  btnPrev.addEventListener('click', () => { if (vis()[i].collect) { try { vis()[i].collect(ctx, true); } catch (_) { /* retour sans contrôle */ } } i--; draw(); });
  btnNext.addEventListener('click', async () => { if (await collect()) { i++; draw(); } });
  finBtns.forEach((b, k) => b.addEventListener('click', async () => {
    if (!(await collect())) return;
    b.disabled = true;
    try { const keep = await o.finish[k].action(ctx); if (keep !== true) m.close(); } catch (e) { K.err(e); } finally { b.disabled = false; }
  }));
  draw();
  return m;
};

/* ================================================================== confirmation destructive */
/* Ré-authentification d'un compte local : code TOTP, ou mot de passe du compte s'il n'a pas de double
   authentification (K.me.totp faux). */
K.reauthField = function () {
  const sansTotp = K.me && ((K.me.source === 'local' && K.me.totp === false) || K.me.source === 'ad');
  const inp = sansTotp ? K.input({ type: 'password', autocomplete: 'current-password', class: 'input', 'aria-label': 'Mot de passe du compte' })
    : K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, class: 'input code-input', 'aria-label': 'Code TOTP à 6 chiffres' });
  return { inp, field: K.field(sansTotp ? 'Mot de passe du compte (ré-authentification)' : 'Code TOTP (ré-authentification)', inp) };
};

K.confirmDanger = function (title, message, name, onok) {
  const inp = K.input({ autocomplete: 'off', spellcheck: 'false' });
  const ra = K.reauthField();
  const body = h('div', {}, K.note(message, 'danger'),
    K.field(h('span', {}, 'Saisir ', h('code', {}, name), ' pour confirmer'), inp),
    K.me && (K.me.source === 'local' || K.me.source === 'ad') ? h('div', { class: 'form' }, h('div', { class: 'sep' }), ra.field) : null);
  K.modal(title, body, [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Confirmer', kind: 'btn-danger-fill', icon: 'triangle-alert', action: async () => {
    if (inp.value !== name) { K.toast('Le nom saisi ne correspond pas.', 'error'); return true; }
    await onok(inp.value, K.me && K.me.totp === false ? ra.inp.value : ra.inp.value.trim());
  } }], { icon: 'triangle-alert', tone: 'danger' });
};


/* ================================================================== libellés et états propres à kastel */
K.ROLE_LABEL = { admin: 'administrateur', operator: 'opérateur', reader: 'lecture seule' };
/* Durée lisible (RPO, âge d'un point) : « 3 h 12 », « 2 j 4 h », « 45 s ». */
K.span = function (s) {
  if (s === null || s === undefined) return '—';
  s = Math.max(0, Math.floor(s));
  const j = K.lang === 'fr' ? ' j' : ' d';
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.floor(s / 60) + ' min';
  if (s < 86400) return Math.floor(s / 3600) + ' h ' + String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  return Math.floor(s / 86400) + j + ' ' + Math.floor((s % 86400) / 3600) + ' h';
};
K.secs = (s) => (s === null || s === undefined) ? '—' : K.num(s, s < 10 ? 1 : 0) + ' s';
const VM_STATE = { 'protégée': 'ok', 'en attente': 'info', 'RPO dépassé': 'warn', 'échec': 'danger', 'non protégée': 'off' };
K.vmState = (st) => K.pill(st, VM_STATE[st] || 'off');
const SESS_STATE = { 'en attente': ['pending', 'clock'], 'en cours': ['info', 'activity'], 'réussie': ['ok'], 'échec': ['danger'], 'annulée': ['off'] };
K.sessState = (st) => { const [k, i] = SESS_STATE[st] || ['off']; return K.pill(st, k, i); };
const VERIF = { 'vérifié': ['ok', 'badge-check'], 'non vérifié': ['off', 'circle-minus'], 'test en cours': ['info', 'activity'], 'échec du test': ['danger', 'circle-x'] };
K.verifState = (st) => { const [k, i] = VERIF[st] || ['off']; return K.pill(st, k, i); };
/* Catégorie d'une alerte (db.alert côté serveur) : types de session et contrôles du planificateur. */
K.ALERT_KIND = { sauvegarde: 'Sauvegarde', test: 'Test de restaurabilité', fichiers: 'Restauration de fichiers', restauration: 'Restauration de VM',
  nettoyage: 'Nettoyage du dépôt', depot: 'Dépôt', vcenter: 'vCenter', index: 'Index des fichiers', rpo: 'RPO', 'rpo-prouve': 'RPO prouvé',
  planificateur: 'Planificateur', hyperv: 'Hyper-V', appbackup: 'Sauvegarde de l\'application', kstore: 'Nœud kstore',
  'kstore-fonction': 'Paramétrage d\'un nœud kstore' };
K.KIND_LABEL = { sauvegarde: 'Sauvegarde', restauration: 'Restauration de VM', test: 'Test de restaurabilité', fichiers: 'Restauration de fichiers', nettoyage: 'Nettoyage du dépôt',
  'pve-sauvegarde': 'Sauvegarde', 'pve-restauration': 'Restauration', 'pve-test': 'Test de restaurabilité', 'pve-fichiers': 'Restauration de fichiers',
  'hv-sauvegarde': 'Sauvegarde Hyper-V', 'hv-restauration': 'Restauration de VM Hyper-V', 'hv-test': 'Test de restaurabilité Hyper-V',
  'sauvegarde-appli': 'Sauvegarde de l\'application', 'kstore-fonction': 'Paramétrage d\'un nœud kstore',
  'reprise-test': 'Test du plan de reprise', reprise: 'Reprise orchestrée', horssite: 'Copie hors site', 'horssite-verif': 'Vérification de la copie hors site',
  'horssite-rapatrier': 'Rapatriement d\'une copie hors site', pca: 'Réplique PCA', 'reip-retour': 'Retour à l\'adresse d\'origine',
  'journaux SQL': 'Sauvegarde des journaux SQL', 'restauration SQL': 'Restauration SQL Server',
  'bande-copie': 'Copie sur bande', 'bande-restauration': 'Restauration depuis la bande', 'bande-verif': 'Relecture d\'une cartouche',
  'bande-analyse': 'Analyse d\'une cartouche', 'bande-inventaire': 'Inventaire de la bandothèque', 'bande-coffre': 'Envoi au coffre',
  'bande-etiquette': 'Nouvelle étiquette de cartouche' };
K.KIND_ICON = { sauvegarde: 'save', restauration: 'rotate-ccw', test: 'badge-check', fichiers: 'file-down', nettoyage: 'trash-2',
  'pve-sauvegarde': 'save', 'pve-restauration': 'rotate-ccw', 'pve-test': 'badge-check', 'pve-fichiers': 'file-down',
  'hv-sauvegarde': 'save', 'hv-restauration': 'rotate-ccw', 'hv-test': 'badge-check', 'sauvegarde-appli': 'hard-drive-download',
  'kstore-fonction': 'hard-drive', 'reprise-test': 'badge-check', reprise: 'life-buoy', horssite: 'earth', 'horssite-verif': 'badge-check',
  'horssite-rapatrier': 'cloud-download', pca: 'server', 'reip-retour': 'undo-2',
  'journaux SQL': 'database', 'restauration SQL': 'database-zap',
  'bande-copie': 'cassette-tape', 'bande-restauration': 'rotate-ccw', 'bande-verif': 'badge-check', 'bande-analyse': 'search',
  'bande-inventaire': 'list-checks', 'bande-coffre': 'lock', 'bande-etiquette': 'tag' };
K.CONSIST = { applicative: 'cohérence applicative (VMware Tools, agent QEMU ou point de contrôle de production Hyper-V)', 'système de fichiers': 'cohérence du système de fichiers', brute: 'cohérence brute (sans quiescence)', 'arrêt': 'VM éteinte (cohérence d\'arrêt)',
  snapshot: 'snapshot du stockage (conteneur en marche)', suspension: 'conteneur suspendu pendant la copie' };
K.consist = (c) => K.CONSIST[c] || c || '—';
K.levelPill = (lvl) => K.pill(lvl === 'error' ? 'erreur' : lvl === 'warning' ? 'avertissement' : 'information', lvl === 'error' ? 'danger' : lvl === 'warning' ? 'warn' : 'info');
/* RPO coloré par rapport à la fréquence du SLA (vert ≤ 1 période, orange ≤ 2, rouge au-delà). */
K.rpo = function (s, freqH) {
  if (s === null || s === undefined) return K.pill('aucun point', 'off');
  const p = freqH ? s / (freqH * 3600) : 0;
  return K.pill(K.span(s), !freqH || p <= 1.05 ? 'ok' : p <= 2 ? 'warn' : 'danger', 'clock');
};
/* Ré-authentification TOTP (opérations sensibles) : renvoie le code saisi, ou null si annulé. Comptes OIDC : la
   vérification se fait côté serveur (redirection vers le fournisseur si l'authentification date de plus de 10 min). */
K.askTotp = function (title, message) {
  if (!K.me || (K.me.source !== 'local' && K.me.source !== 'ad')) return Promise.resolve('');
  return new Promise((resolve) => {
    const ra = K.reauthField();
    let done = false;
    K.modal(title, h('div', { class: 'form' }, message ? K.note(message, 'warn') : null, ra.field), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Valider', kind: 'btn-primary', icon: 'shield-check', action: () => { done = true; resolve(K.me.totp === false ? ra.inp.value : ra.inp.value.trim()); } },
    ], { icon: 'shield-check', onClose: () => { if (!done) resolve(null); } });
  });
};

/* Texte de plusieurs lignes venu du serveur (journal de session) : chaque ligne traduite à part (horodatage gardé). */
K.tLines = (txt) => String(txt).split('\n').map((l) => K.t(l)).join('\n');

/* ================================================================== suivi d'une session de l'appliance
   (GET /api/v1/sessions/{id} une fois par seconde : état, progression, journal) */
K.watchSession = function (sid, title, opts = {}) {
  return new Promise((resolve) => {
    const log = h('pre', { class: 'joblog' });
    const status = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' ', K.t('En attente…'));
    const prog = h('div', { class: 'sess-prog' });
    const extra = h('div');
    let fini = false, timer = null, vu = 0;
    const m = K.modal(title, h('div', {}, status, prog, log, extra), [
      K.can('operator') ? { label: 'Annuler la session', kind: 'btn-danger left', icon: 'circle-slash', close: false, action: async () => {
        await K.post('/api/v1/sessions/' + encodeURIComponent(sid) + '/cancel'); K.toast('Annulation demandée.', 'info'); return true;
      } } : null,
      { label: 'Fermer', action: () => { if (!fini) K.toast('La session continue en arrière-plan (page Sessions).'); } },
    ].filter(Boolean), { wide: true, icon: opts.icon || 'activity', onClose: () => { clearTimeout(timer); if (!fini) resolve(null); } });
    async function tick() {
      let s;
      try { s = await K.get('/api/v1/sessions/' + encodeURIComponent(sid)); } catch (e) {
        K.clear(status).append(K.pill(K.t('Suivi impossible : ') + (e.detail || e.message), 'danger')); return;
      }
      const txt = s.log || '';
      if (txt.length !== vu) { log.textContent = K.tLines(txt); vu = txt.length; log.scrollTop = log.scrollHeight; }
      K.clear(prog).append(K.bar((s.progress || 0) * 100, 'ok'), h('span', { class: 'muted' }, Math.round((s.progress || 0) * 100) + ' %'));
      if (s.state === 'en attente' || s.state === 'en cours') {
        K.clear(status).append(h('span', { class: 'spin' }), ' ', K.sessState(s.state));
        timer = setTimeout(tick, 1000); return;
      }
      fini = true;
      const ann = m.foot.querySelector('.btn-danger'); if (ann) ann.remove();   // session terminée : plus rien à annuler
      K.add(K.clear(status), K.sessState(s.state), s.ended && s.started ? h('span', { class: 'muted' }, ' ', K.t('en {d}', { d: K.span(s.ended - s.started) })) : null);
      if (s.error) extra.append(K.note(s.error, 'danger'));
      if (opts.onDone) { try { opts.onDone(s, extra, m); } catch (_) { /* affichage seulement */ } }
      resolve(s);
    }
    tick();
  });
};

/* ================================================================== écrans dans la coquille de ksocle */
K.go = (route) => { if (location.hash !== '#/' + route) location.hash = '#/' + route; else K.refresh(); };
K.params = function () {
  const hsh = location.hash.replace(/^#\/?/, '');
  const [path, qs] = hsh.split('?');
  return { path: path || '', q: new URLSearchParams(qs || '') };
};
K.setQuery = function (kv) {
  const { path, q } = K.params();
  for (const [k, v] of Object.entries(kv)) { if (v === null || v === undefined || v === '') q.delete(k); else q.set(k, v); }
  const s = q.toString();
  history.replaceState(null, '', '#/' + path + (s ? '?' + s : ''));
};

const erreurEcran = (e) => h('div', {}, K.pageHead(null, null), K.note(K.t('Erreur : ') + (e.detail || e.message), 'danger'));
let VUE = null;               /* écran affiché : { key, zone, ctx } */
let passe = 0;
/* Dessine l'écran courant ; soft : même écran relu, sans le vider ni perdre la position. */
async function dessiner(soft) {
  const v = VUE, seq = ++passe;
  if (!v) return;
  if (!soft) K.clear(v.zone).append(K.loading());
  const contenu = h('div');
  const vivant = () => seq === passe && VUE === v && v.ctx.actif();
  try {
    await K.pret;
    if (!vivant()) return;
    await K.pages[v.key].render(contenu, K.params().q);
  } catch (e) {
    if (!vivant() || e.status === 401) return;
    K.clear(v.zone).append(erreurEcran(e));
    return;
  }
  if (!vivant()) return;
  const haut = window.scrollY;
  if (soft) v.zone.style.minHeight = v.zone.offsetHeight + 'px';
  K.clear(v.zone).append(contenu);
  if (soft) {
    window.scrollTo({ top: haut, behavior: 'instant' });
    requestAnimationFrame(() => { v.zone.style.minHeight = ''; if (window.scrollY !== haut) window.scrollTo({ top: haut, behavior: 'instant' }); });
  }
  // retours de compatibilité (sur consentement) : accord demandé une fois par ouverture de l'interface, administrateur seulement
  if (!K._fbAsked && K.can('admin') && K.fbFirstOpen) { K._fbAsked = true; K.fbFirstOpen(); }
}
K.refresh = () => dessiner(true);
const fermerFenetres = () => { clearTimeout(K._auto); document.querySelectorAll('#k-fenetres .modal-back:not(.sticky)').forEach((m) => m.remove()); };
const ecran = (s) => ({ titre: 'k.' + s.key, role: s.admin ? 'admin' : s.operator ? 'operator' : 'reader', nav: s.parent || s.key,
  fn: (page, ctx) => {
    fermerFenetres();
    K.cur = s.key;
    document.body.dataset.section = s.sec;
    const zone = h('div', { class: 'kastel' });
    page.append(zone);
    VUE = { key: s.key, zone, ctx };
    K.ctx = ctx;                  /* cartes de ksocle posées dans une page (mise en service) */
    ctx.surNettoyage(() => { fermerFenetres(); if (VUE && VUE.zone === zone) VUE = null; });
    return dessiner(false);
  } });

K.loadAlerts = async function () {
  try { K.alertCount = (await K.get('/api/v1/alerts/list')).alerts.length; } catch (_) { K.alertCount = 0; }
  compteurNav('problemes', K.alertCount, 'ko');
};
/* À droite de la barre du haut : nom de la machine, relecture de l'écran. */
function barre() {
  const nom = K.setup.hostname;
  document.getElementById('tb-app').replaceChildren(h('div', { class: 'kastel tb-k' },
    nom ? h('span', { class: 'tb-machine', title: 'Nom de la machine' }, K.icon('server', 'ico-sm'), nom) : null,
    h('button', { class: 'tb-relire', type: 'button', title: 'Rafraîchir', 'aria-label': 'Rafraîchir', onclick: () => (VUE ? K.refresh() : rafraichirEcran()) }, K.icon('refresh-cw'))));
}
const entreeMenu = (s) => ({ route: s.key, cle: 'k.' + s.key, ico: K.icon(s.icon).outerHTML, role: s.admin ? 'admin' : s.operator ? 'operator' : 'reader', avant: s.avant });
const pagesAdmin = () => K.SECTIONS.filter((s) => s.group === 'Administration').map(entreeMenu);
/* Ports : entrée posée par ksocle dans son propre groupe Infrastructure, rangée dans celui de kastel. */
function rangerPorts() {
  const lien = $('#nav-admin .nav-item[data-route="ports"]'), voisin = $('#nav-menu .nav-item[data-route="repositories"]');
  if (!lien || !voisin) return;
  const titre = lien.previousElementSibling;
  voisin.parentNode.append(lien);
  if (titre && titre.classList.contains('nav-group-title')) titre.remove();
}
/* Session ouverte : compte de kastel, nom de la machine et mode du système lus avant le premier écran. */
function entree() {
  K.pret = (async () => {
    const [me, m, maj] = await Promise.all([K.get('/api/v1/me'), K.get('/api/v1/auth/methods'), K.get('/api/v1/updates').catch(() => ({}))]);
    K.me = me; K.immuable = !!maj.immutable;
    K.setup = { hostname: m.hote || '', version: m.version || '' };
    COQ.opts.adminEnPlus = pagesAdmin();
    coqMenu();
    rangerPorts();
    $$('.sidenav .nav-item').forEach((a) => { if (a.dataset.route === (K.section(K.cur).parent || K.cur)) a.classList.add('active'); });
    document.getElementById('nav-foot').textContent = 'kastel ' + K.setup.version;
    barre();
    socleAide(m);          // menu d'aide du logo : barre dessinée après le chargement du dictionnaire
    K.loadAlerts();
  })();
  K.pret.catch(() => {});
}
function sortie() { fermerFenetres(); document.querySelectorAll('#k-fenetres .modal-back').forEach((m) => m.remove()); K.me = null; VUE = null; }

K.demarrer = async function () {
  if (K.lang === 'en') { try { await chargeDico(); } catch (_) { /* dictionnaire illisible : textes en français */ } }
  const en = (x) => (DICO ? traduit(x, 0) || x : x);
  textes(K.SECTIONS.map((s) => ['k.' + s.key, s.label, en(s.label)]).concat(K.TEXTES.map(([k, x]) => [k, x, en(x)])));
  const groupes = [['Vue d\'ensemble', 'ico-cyan'], ['Protection', 'ico-green'], ['Restauration', 'ico-magenta'], ['Infrastructure', 'ico-orange']];
  textes(groupes.map(([g]) => ['k.g.' + g, g, en(g)]));
  window.SOCLE = { ...K.SOCLE, fonctions: K.SOCLE.fonctions.map((x) => esc(en(x))) };
  kyTheme.surChangement(() => { if (VUE) K.refresh(); });
  K.fenetres();
  coquille({
    nom: 'kastel', logo: '/static/logo.svg', entree, sortie,
    menu: groupes.map(([g, couleur]) => ({ titre: 'k.g.' + g, couleur, entrees: K.SECTIONS.filter((s) => s.group === g && !s.parent && !s.socleMenu).map(entreeMenu) })),
    adminEnPlus: pagesAdmin(),
    ecrans: Object.fromEntries(K.SECTIONS.filter((s) => K.pages[s.key]).map((s) => [s.key, ecran(s)])),
  });
};
/* Rafraîchissement périodique d'une page (tableau de bord, sessions) : arrêté au changement de page. */
K.autoRefresh = function (ms) {
  const cur = K.cur;
  clearTimeout(K._auto);
  K._auto = setTimeout(() => { if (K.cur === cur && !document.querySelector('.modal-back') && !document.hidden) K.refresh(); else if (K.cur === cur) K.autoRefresh(ms); }, ms);
};
