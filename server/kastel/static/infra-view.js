/* infra-view.js — composant commun du schéma « Infrastructure de sauvegarde » de kastel, le même dans l'interface web
 * (page Infrastructure › Infrastructure de sauvegarde) et dans la vue globale du plugin du vSphere Client (onglet
 * Situation, chargé par angular.json › scripts).
 *
 * Usage : InfraView.render(element, donnees, 'fr'|'en', 'auto'|'light'|'dark')
 *   donnees = GET /api/v1/infrastructure?lang=… (interface) ou GET /plugin/api/infrastructure?lang=… (plugin) :
 *   { svg, css, nodes: [{ id, label, state, state_label, detail: [{ k, v, type: int|text|bytes|date }] }], states }.
 * Seuls le SVG et la feuille de style (data.svg, data.css) sont insérés comme balisage ; tout le reste
 * (libellés, valeurs du détail) passe par textContent. Rendu : légende des quatre états (forme + libellé, lisible sans les couleurs), schéma SVG généré et échappé par le
 * serveur (boîtes <g class="ki-n" data-boite="ID" tabindex="0" role="button">), panneau de détail de la boîte choisie
 * (clic, Entrée ou Espace ; Échap ferme), sélection visible (classe ki-sel), gardée d'un rafraîchissement à l'autre.
 * Thème : classe psv-light / psv-dark du conteneur ('auto' suit prefers-color-scheme).
 * Aucune dépendance, aucune ressource externe (réseaux isolés). */
(function (racine) {
  'use strict';
  var STYLE_ID = 'kiv-style';
  var choix = {};          // boîte choisie par conteneur (id de l'élément, sinon « defaut »)

  var TXT = {
    fr: { leg: 'États', hint: 'Choisissez un élément du schéma (clic, ou Tab puis Entrée) pour afficher son détail.',
      fermer: 'Fermer le détail', etat: 'État', vide: 'Aucun détail pour cet élément.', inactif: 'lien en pointillé : inactif',
      region: 'Détail de l\'élément choisi', defile: 'Schéma plus large que la fenêtre : faites-le défiler horizontalement.' },
    en: { leg: 'States', hint: 'Pick an element of the diagram (click, or Tab then Enter) to show its details.',
      fermer: 'Close details', etat: 'State', vide: 'No details for this element.', inactif: 'dashed link: inactive',
      region: 'Details of the selected element', defile: 'The diagram is wider than the window: scroll it horizontally.' }
  };
  var UNITES = { fr: ['o', 'Ko', 'Mo', 'Go', 'To', 'Po'], en: ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] };
  var FORMES = { ok: 1, warn: 1, ko: 1, off: 1 };     // même dessin que les pastilles du schéma (infra_sauvegarde.FORMES)
  var STYLE = '.kiv .kiv-top{display:flex;flex-wrap:wrap;align-items:center;gap:6px 18px;margin:0 0 8px}' +
    '.kiv .kiv-leg{display:flex;flex-wrap:wrap;align-items:center;gap:6px 18px;margin:0;padding:0;list-style:none;font-size:13px;color:var(--ps-fg2)}' +
    '.kiv .kiv-leg li{display:inline-flex;align-items:center;gap:6px}.kiv .kiv-leg .kiv-lt{font-weight:600;color:var(--ps-fg)}' +
    '.kiv .kiv-leg svg{width:16px;height:16px;flex:0 0 auto}' +
    '.kiv .kiv-leg i{display:inline-block;width:24px;height:0;border-top:2px dashed var(--ki-off)}' +
    '.kiv .kiv-body{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start}' +
    '.kiv .psv-canvas{flex:0 1 auto;max-width:100%;box-sizing:border-box}' +
    '.kiv .kiv-det{flex:1 1 260px;max-width:420px;box-sizing:border-box;background:var(--ps-bx);border:1px solid var(--ps-bd);' +
    'border-radius:4px;padding:12px 14px;font-size:13px;line-height:1.45;color:var(--ps-fg)}' +
    '.kiv .kiv-det h4{margin:0 0 6px;font-size:15px;line-height:1.3;font-weight:600;color:var(--ps-fg);padding-right:28px}' +
    '.kiv .kiv-det .kiv-st{display:flex;align-items:center;gap:6px;margin:0 0 10px;font-weight:600}' +
    '.kiv .kiv-det .kiv-st svg{width:16px;height:16px}' +
    '.kiv .kiv-det dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:5px 14px;margin:0}' +
    '.kiv .kiv-det dt{color:var(--ps-fg2)}.kiv .kiv-det dd{margin:0;overflow-wrap:anywhere}' +
    '.kiv .kiv-det .kiv-rel{color:var(--ps-fg2)}' +
    '.kiv .kiv-hint{margin:0;color:var(--ps-fg2)}.kiv .kiv-defile{margin:0;font-size:13px;color:var(--ps-fg2);font-style:italic}.kiv .kiv-defile[hidden]{display:none}' +
    '.kiv .kiv-det{position:relative}.kiv .kiv-x{position:absolute;top:8px;right:8px;width:26px;height:26px;padding:0;' +
    'font:inherit;font-size:18px;line-height:24px;background:none;border:1px solid transparent;border-radius:3px;color:var(--ps-fg2);cursor:pointer}' +
    '.kiv .kiv-x:hover{border-color:var(--ps-bd);color:var(--ps-fg)}.kiv .kiv-x:focus-visible{outline:2px solid var(--ps-tcp);outline-offset:1px}' +
    '.kiv .ki-n:focus-visible{outline:none}';

  function locale(lang) { return lang === 'en' ? 'en-GB' : 'fr-FR'; }

  function octets(n, lang) {
    var u = UNITES[lang] || UNITES.fr, x = Number(n), i = 0;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return x.toLocaleString(locale(lang), { maximumFractionDigits: i && x < 100 ? 1 : 0 }) + ' ' + u[i];
  }
  function relatif(sec, lang) {
    if (typeof Intl === 'undefined' || !Intl.RelativeTimeFormat) return '';
    var d = Math.round(Date.now() / 1000 - sec), rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
    if (Math.abs(d) < 60) return rtf.format(0, 'second');
    if (Math.abs(d) < 3600) return rtf.format(-Math.round(d / 60), 'minute');
    if (Math.abs(d) < 86400) return rtf.format(-Math.round(d / 3600), 'hour');
    return rtf.format(-Math.round(d / 86400), 'day');
  }
  function mk(tag, cls, texte) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (texte !== undefined && texte !== null) e.textContent = String(texte);
    return e;
  }
  /* Pastille d'état : seul contenu SVG construit ici, à partir de formes fixes (aucune donnée insérée). */
  function forme(e) {
    var ns = 'http://www.w3.org/2000/svg', s = document.createElementNS(ns, 'svg');
    s.setAttribute('viewBox', '0 0 16 16'); s.setAttribute('aria-hidden', 'true'); s.setAttribute('focusable', 'false');
    var f = FORMES[e] ? e : 'off', x;
    if (f === 'ok' || f === 'off') { x = document.createElementNS(ns, 'circle'); x.setAttribute('cx', '8'); x.setAttribute('cy', '8'); x.setAttribute('r', f === 'ok' ? '5.5' : '5'); }
    else if (f === 'warn') { x = document.createElementNS(ns, 'path'); x.setAttribute('d', 'M8 2L14.5 13H1.5z'); }
    else { x = document.createElementNS(ns, 'rect'); x.setAttribute('x', '3'); x.setAttribute('y', '3'); x.setAttribute('width', '10'); x.setAttribute('height', '10'); x.setAttribute('transform', 'rotate(45 8 8)'); }
    x.setAttribute('class', 'ki-d ki-' + f);
    s.appendChild(x);
    return s;
  }
  /* Valeur du détail selon son type (entier, octets, date en secondes UTC, texte déjà traduit) : nœud texte seulement. */
  function valeur(d, lang) {
    var dd = mk('dd'), v = d.v;
    if (v === null || v === undefined || v === '') { dd.textContent = '—'; return dd; }
    if (d.type === 'int') dd.textContent = Number(v).toLocaleString(locale(lang));
    else if (d.type === 'bytes') dd.textContent = octets(v, lang);
    else if (d.type === 'date') {
      var t = Number(v);
      if (!isFinite(t) || t <= 0) { dd.textContent = '—'; return dd; }
      dd.textContent = new Date(t * 1000).toLocaleString(locale(lang), { dateStyle: 'medium', timeStyle: 'short' });
      var r = relatif(t, lang);
      if (r) { dd.appendChild(document.createTextNode(' ')); dd.appendChild(mk('span', 'kiv-rel', '(' + r + ')')); }
    } else dd.textContent = String(v);
    return dd;
  }

  function render(el, data, lang, theme) {
    lang = lang === 'en' ? 'en' : 'fr';
    var t = TXT[lang], cle = el.id || 'defaut';
    var css = (data.css || '') + STYLE, st = document.getElementById(STYLE_ID);
    if (!st) { st = document.createElement('style'); st.id = STYLE_ID; document.head.appendChild(st); }
    if (st.textContent !== css) st.textContent = css;
    el.classList.add('psv', 'kiv');
    el.classList.remove('psv-auto', 'psv-light', 'psv-dark');
    el.classList.add('psv-' + (theme === 'light' || theme === 'dark' ? theme : 'auto'));
    while (el.firstChild) el.removeChild(el.firstChild);
    var etats = data.states || {};
    var top = mk('div', 'kiv-top'), leg = mk('ul', 'kiv-leg');
    leg.appendChild(mk('li', 'kiv-lt', t.leg));
    ['ok', 'warn', 'ko', 'off'].forEach(function (e) {
      if (!etats[e]) return;
      var li = mk('li'); li.appendChild(forme(e)); li.appendChild(document.createTextNode(etats[e])); leg.appendChild(li);
    });
    var li = mk('li'), trait = mk('i'); trait.setAttribute('aria-hidden', 'true');
    li.appendChild(trait); li.appendChild(document.createTextNode(t.inactif)); leg.appendChild(li);
    var aide = mk('p', 'kiv-defile', t.defile); aide.hidden = true;
    top.appendChild(leg); top.appendChild(aide); el.appendChild(top);
    var corps = mk('div', 'kiv-body'), canvas = mk('div', 'psv-canvas');
    canvas.innerHTML = data.svg || '';          // SVG généré et échappé par le serveur (infra_sauvegarde.py)
    var det = mk('section', 'kiv-det');
    det.setAttribute('aria-live', 'polite'); det.setAttribute('aria-label', t.region);
    corps.appendChild(canvas); corps.appendChild(det); el.appendChild(corps);
    var noeuds = {};
    (data.nodes || []).forEach(function (n) { noeuds[n.id] = n; });
    var boites = el.querySelectorAll('.ki-n[data-boite]');

    function vide() {
      while (det.firstChild) det.removeChild(det.firstChild);
      det.appendChild(mk('p', 'kiv-hint', t.hint));
    }
    function boite(id) {
      for (var i = 0; i < boites.length; i++) if (boites[i].getAttribute('data-boite') === id) return boites[i];
      return null;
    }
    function montrer(id, focus) {
      var n = id ? noeuds[id] : null;
      Array.prototype.forEach.call(boites, function (b) {
        var on = !!n && b.getAttribute('data-boite') === id;
        b.classList.toggle('ki-sel', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      if (!n) { choix[cle] = null; vide(); return; }
      choix[cle] = id;
      while (det.firstChild) det.removeChild(det.firstChild);
      var x = mk('button', 'kiv-x', '×');
      x.type = 'button'; x.setAttribute('aria-label', t.fermer); x.title = t.fermer;
      x.addEventListener('click', function () { var b = boite(id); montrer(null); if (b) b.focus(); });
      det.appendChild(x);
      det.appendChild(mk('h4', null, n.label));
      var p = mk('p', 'kiv-st');
      p.appendChild(forme(n.state));
      p.appendChild(mk('span', null, t.etat + ' : ' + (n.state_label || etats[n.state] || n.state)));
      det.appendChild(p);
      if (n.detail && n.detail.length) {
        var dl = mk('dl');
        n.detail.forEach(function (d) { dl.appendChild(mk('dt', null, d.k)); dl.appendChild(valeur(d, lang)); });
        det.appendChild(dl);
      } else det.appendChild(mk('p', 'kiv-hint', t.vide));
      if (focus) { var b = boite(id); if (b && document.activeElement !== b) b.focus(); }
    }
    Array.prototype.forEach.call(boites, function (b) {
      b.setAttribute('aria-pressed', 'false');
      // focus sans défilement du schéma (le clic ne doit pas déplacer la vue d'un schéma plus large que l'écran)
      b.addEventListener('mousedown', function (ev) { ev.preventDefault(); try { b.focus({ preventScroll: true }); } catch (_) { b.focus(); } });
      b.addEventListener('click', function () { montrer(b.getAttribute('data-boite')); });
      b.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') { ev.preventDefault(); montrer(b.getAttribute('data-boite')); }
        else if (ev.key === 'Escape') { montrer(null); }
      });
    });
    if (choix[cle] && noeuds[choix[cle]]) montrer(choix[cle]); else vide();
    // schéma à peine plus large que la place : réduit jusqu'à 96 % (textes de 12,5 px → 12 px au moins), sinon
    // défilement horizontal à taille réelle
    var svg = canvas.querySelector('svg'), w0 = svg ? parseFloat(svg.getAttribute('width')) : 0;
    function ajuster() {
      if (!svg || !w0 || !canvas.isConnected) return;
      var place = canvas.parentNode.clientWidth - 10;
      svg.style.width = place < w0 && place >= 0.96 * w0 ? place + 'px' : '';
      svg.style.height = 'auto';
      aide.hidden = !(place < 0.96 * w0);
    }
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(ajuster);
    return { select: function (id) { montrer(id, true); } };
  }

  racine.InfraView = { render: render };
})(typeof window !== 'undefined' ? window : this);
