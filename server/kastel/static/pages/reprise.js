/* kastel — module Reprise (0.6.2) : niveaux de service Bronze / Silver / Gold / Platinum (valeurs modifiables), PRA,
   PCA en option, schéma de reprise de chaque VM (VM → dépôt local → copie hors site → réplique du site B, RPO/RTO
   visés et prouvés, dernier test), note de conformité, règle 3-2-1-1-0, vue globale par dossier, plans de reprise
   (groupes, ordre, dépendances, délais, changement d'adresse, test et reprise orchestrée, runbook), exceptions
   datées, fenêtres d'interdiction, estimation avant validation, rapport PRA/PCA imprimable (PDF). Copie sur bandes LTO
   (GFS) : bandothèque et classes gardées dans l'éditeur de niveau, boîte « Bandes LTO » du schéma de la VM et ses
   copies sur bande (restauration depuis la bande, pages/bandes.js).
   API : /api/v1/reprise/… (server/kastel/reprise_api.py). */
'use strict';
(function () {
  const { h } = K;
  const enc = encodeURIComponent;
  const NS = 'http://www.w3.org/2000/svg';
  const NIVEAUX = ['bronze', 'silver', 'gold', 'platinum'];
  const LIB = { bronze: 'Bronze', silver: 'Silver', gold: 'Gold', platinum: 'Platinum', custom: 'SLA sans niveau', none: 'Sans niveau' };
  const ETAT = { ok: 'ok', warn: 'warn', ko: 'danger', na: 'off' };
  const JOURS = ['lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.', 'dim.'];
  const JOURS_LONGS = ['lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche'];
  /* Politique GFS d'un niveau, en une ligne : bandothèque, classes gardées, jour, WORM. */
  const gfs = (l, nom) => [nom || K.t('bandothèque retirée'), [l.tape_weekly_keep ? K.t('{n} hebdo.', { n: l.tape_weekly_keep }) : null, l.tape_monthly_keep ? K.t('{n} mensuelles', { n: l.tape_monthly_keep }) : null,
    l.tape_yearly_keep ? K.t('{n} annuelles', { n: l.tape_yearly_keep }) : null].filter(Boolean).join(', ') || K.t('aucune classe'), K.t('le {j}', { j: K.t(JOURS_LONGS[l.tape_weekday || 0]) }), l.tape_worm ? 'WORM' : null].filter(Boolean).join(' · ');
  // libellés de la cohérence applicative : ceux de la page SLA (slas.js)
  const CONSIST = { required: 'exigée', preferred: 'préférée', disabled: 'désactivée' };
  const CONSIST_LONG = { preferred: 'Préférée (repli signalé par une alerte)', required: 'Exigée (échec de la session sinon)', disabled: 'Désactivée (cohérence brute)' };

  /* Pastille de niveau (couleur propre à chaque niveau, texte toujours lisible). */
  K.niveauPill = (n) => n ? h('span', { class: 'pill lvl lvl-' + n }, K.icon('medal'), LIB[n] || n) : K.pill('sans niveau', 'off');
  const scorePill = (s) => s === null || s === undefined ? K.pill('—', 'off', false) : K.pill(s + ' %', s >= 85 ? 'ok' : s >= 50 ? 'warn' : 'danger', 'gauge');
  const heures = (n) => n === null || n === undefined || n === 0 ? '—' : n >= 24 && n % 24 === 0 ? K.plural(n / 24, 'jour') : n + ' h';
  // états de la réplique PCA (cycle commun, server/kastel/_vendor/repli/cycle.py)
  const REP_ETAT = { inventoriee: 'inventoriée', synchro: 'synchronisée', test: 'en test', basculee: 'basculée', retour: 'retour en cours', migree: 'bascule confirmée' };
  const jours = (n) => !n ? K.t('aucun') : n === 1 ? K.t('quotidien') : n === 7 ? K.t('hebdomadaire') : n === 30 ? K.t('mensuel') : K.t('tous les {d} j', { d: n });

  /* ================================================================== schéma de reprise d'une VM (SVG)
     Boîtes : VM (production) → dépôt local (rétention) → copie hors site ; dépôt local → bandes LTO (GFS, coffre) en
     dessous ; réplique du site B (PCA) reliée à la VM par-dessus. Chaque lien porte le visé et le prouvé, en vert / orange / rouge (gris : non prévu). Texte ≥ 12 px,
     couleurs du thème (clair / sombre). Chaque lien relie le bord de deux boîtes (data-de / data-vers : test). */
  function el(tag, attrs, ...kids) {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) e.setAttribute(k, String(v));
    for (const c of kids.flat(Infinity)) { if (c === null || c === undefined || c === false) continue; e.append(c instanceof Node ? c : document.createTextNode(String(c))); }
    return e;
  }
    const icon = (name, x, y, size, cls) => el('svg', { x, y, width: size, height: size, viewBox: '0 0 24 24', class: 'sico ' + (cls || '') },
    el('use', { href: '/static/icons.svg#i-' + name }));
  // date seule (fin d'une exception), heure de Paris
  const jour = (ts) => new Date(ts * 1000).toLocaleDateString(K.locale(), { timeZone: 'Europe/Paris' });
  const cut = (s, n) => (s && s.length > n ? s.slice(0, n - 1) + '…' : (s || ''));
  const cls = (st) => st === 'ok' ? 'ok' : st === 'warn' ? 'warn' : st === 'ko' ? 'ko' : 'off';
  const age = (ts, now) => ts ? K.span(now - ts) : null;

  K.repriseSchema = function (d) {
    const W = 1180, H = 540, BW = 200, BH = 150, Y = 70, Y2 = 270, X = [10, 360, 710, 970];
    const now = d.now;
    const st = {}; for (const c of (d.conformity || {}).checks || []) st[c.key] = c;
    const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': K.t('Schéma de reprise de {n}', { n: d.name }) });
    const defs = el('defs');
    for (const c of ['ok', 'warn', 'ko', 'off']) {
      defs.append(el('marker', { id: 'krp-' + c, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 10, markerHeight: 10, markerUnits: 'userSpaceOnUse', orient: 'auto' },
        el('path', { d: 'M0,0 L10,5 L0,10 z', class: 'pointe ' + c })));
    }
    svg.append(defs);
    // une ligne de boîte : texte (traduit puis coupé à la largeur de la boîte) ou [texte, classe]
    const box = (i, key, ic, icls, titre, lignes, etat, yb) => {
      const x = X[i], y = yb || Y;
      svg.append(el('rect', { x, y, width: BW, height: BH, rx: 4, class: 'bx' + (etat === 'off' ? ' bx-off' : ''), 'data-boite': key }),
        icon(ic, x + 14, y + 14, 24, icls), el('text', { x: x + 46, y: y + 32, class: 'nom' }, cut(K.t(titre), 13)));
      lignes.filter(Boolean).slice(0, 5).forEach((l, j) => {
        const [s, c] = Array.isArray(l) ? l : [l, 't'];
        svg.append(el('text', { x: x + 14, y: y + 62 + j * 20, class: c }, cut(K.t(String(s)), 24)));
      });
      svg.append(el('circle', { cx: x + BW - 16, cy: y + 26, r: 6, class: cls(etat) }));
    };
    const lien = (n, de, vers, dd, etat, lx, ly, max, ...labels) => {
      svg.append(el('path', { d: dd, class: 'l ' + cls(etat), 'data-lien': n, 'data-de': de, 'data-vers': vers, 'marker-end': `url(#krp-${cls(etat)})` }),
        el('path', { d: dd, class: 'flux ' + cls(etat) }));
      labels.forEach((l, j) => { if (l) svg.append(el('text', { x: lx, y: ly + j * 17, class: 'lab', 'text-anchor': 'middle' }, cut(String(l), max))); });
    };
    const o = d.offsite || {};
    const pca = d.pca || {};
    const s = d.sla || {};
    // ---------------------------------------------------------------- boîtes
    box(0, 'vm', 'monitor', 'ico', d.name, [
      [d.level ? K.t('Niveau {n}', { n: LIB[d.level] }) : s.name ? K.t('SLA {n}', { n: s.name }) : K.t('Sans niveau'), 'nom-s'],
      d.folder ? [d.folder.split('/').slice(-2).join('/'), 't'] : null,
      d.vm && d.vm.host ? K.t('hôte {h}', { h: d.vm.host }) : null,
      d.exception ? [K.t('exception : {d}', { d: jour(d.exception.until) }), 'warn-t'] : null], d.sla ? 'ok' : 'ko');
    box(1, 'depot', 'database', 'ico-i', 'Dépôt local', [
      d.repository ? [d.repository.name, 'ip'] : ['aucun dépôt', 'ko-t'],
      s.retention_days ? K.t('rétention : {d} jours', { d: s.retention_days }) : K.t('rétention : {n}', { n: K.plural(s.retention_points || 0, 'point') }),
      d.keep_monthly || d.keep_yearly ? K.t('+ {m} mensuels, {a} annuels', { m: d.keep_monthly, a: d.keep_yearly }) : null,
      K.plural(d.points || 0, 'point', 'points'),
      d.repository_immutable ? ['coffre immuable kstore', 'ok-t'] : null], st.rpo ? st.rpo.state : 'ko');
    box(2, 'horssite', 'earth', 'ico-p', 'Hors site', o.every_days ? [
      o.repository ? [o.repository.name, 'ip'] : ['aucun dépôt hors site', 'ko-t'],
      K.t('copie : {f}', { f: jours(o.every_days) }),
      o.last_copy ? K.t('dernière : {a}', { a: age(o.last_copy, now) }) : ['aucune copie', 'ko-t'],
      o.immutable_required ? [o.immutable ? 'immuable (kstore)' : 'immuable exigé', o.immutable ? 'ok-t' : 'ko-t'] : null]
      : ['non prévue', '(règle 3-2-1-1-0)'], st.hors_site ? st.hors_site.state : 'off');
    const rep = pca.replica;
    const repEtat = !pca.requested ? 'off' : !rep ? 'ko' : rep.up_to_date || rep.state === 'migree' ? 'ok' : rep.last_sync_ok === false ? 'ko' : 'warn';
    box(3, 'replique', 'server', 'ico-r', 'Réplique', pca.requested ? [
      ['PCA demandé', 'nom-s'],
      rep ? [K.t('état : {e}', { e: K.t(REP_ETAT[rep.state] || rep.state) }), repEtat === 'ok' ? 'ok-t' : repEtat === 'ko' ? 'ko-t' : 'warn-t'] : ['aucune cible : PRA seul', 'ko-t'],
      K.t('RPO / RTO : {a} / {b} min', { a: pca.rpo_minutes, b: pca.rto_minutes }),
      rep ? (rep.age_s !== null && rep.age_s !== undefined ? K.t('dernière passe : {a}', { a: K.span(rep.age_s) }) : ['jamais synchronisée', 'ko-t']) : null,
      rep && rep.replica_name ? [rep.replica_name, 'ip'] : null] : [['PCA non demandé', 'nom-s'], 'PRA seul :', 'sauvegarde + hors site'],
    repEtat);
    // bandes LTO (copie GFS du niveau) : état réel tiré du catalogue des cartouches (faits_vm()['tape'])
    const tp = d.tape;
    const tpEtat = tp ? (st.bande ? (st.bande.state === 'na' ? 'off' : st.bande.state) : 'ko') : 'off';
    const pol = (tp && tp.policy) || {};
    const garde = [pol.weekly ? K.t('{n} sem.', { n: pol.weekly }) : null, pol.monthly ? K.t('{n} mois', { n: pol.monthly }) : null, pol.yearly ? K.t('{n} ans', { n: pol.yearly }) : null].filter(Boolean).join(' · ');
    box(2, 'bande', 'cassette-tape', 'ico-a', 'Bandes LTO', tp ? [
      [cut(tp.library.name, 22), 'ip'],          // police à chasse fixe : 22 caractères tiennent dans la boîte
      garde ? K.t('garde : {g}', { g: garde }) : ['aucune classe GFS', 'warn-t'],
      tp.last_copy ? K.t('dernière : {a}', { a: age(tp.last_copy, now) }) : ['aucune copie', 'ko-t'],
      tp.verify_failed ? ['relecture en échec', 'ko-t'] : tp.copies ? K.t('{n} copie(s) · {b}', { n: tp.copies, b: tp.last_barcode || '—' }) : null,
      tp.worm || tp.in_vault ? [[tp.worm ? K.t('WORM') : null, tp.in_vault ? K.t('au coffre') : null].filter(Boolean).join(' · '), 'ok-t']
        : pol.worm ? ['WORM exigé', 'warn-t'] : null]
      : [['non prévue', 'nom-s'], 'bandothèque à choisir', 'dans le niveau'], tpEtat, Y2);
    // ---------------------------------------------------------------- liens
    const ym = Y + BH / 2, g1 = (X[0] + BW + X[1]) / 2, g2 = (X[1] + BW + X[2]) / 2;
    lien(1, 'vm', 'depot', `M${X[0] + BW},${ym} H${X[1]}`, st.rpo && st.rpo.state, g1, ym - 40, 22,
      s.frequency_hours ? K.t('toutes les {f} h', { f: s.frequency_hours }) : K.t('aucune sauvegarde'), d.rpo_hours ? K.t('RPO visé {r}', { r: heures(d.rpo_hours) }) : null);
    svg.append(el('text', { x: g1, y: ym + 26, class: 'lab', 'text-anchor': 'middle' }, cut(d.proven_point ? K.t('prouvé : {a}', { a: age(d.proven_point, now) }) : K.t('RPO non prouvé'), 22)),
      el('text', { x: g1, y: ym + 43, class: 'lab', 'text-anchor': 'middle' }, cut(d.last_point ? K.t('dernier : {a}', { a: age(d.last_point, now) }) : K.t('aucun point'), 22)));
    lien(2, 'depot', 'horssite', `M${X[1] + BW},${ym} H${X[2]}`, st.hors_site ? st.hors_site.state : 'off', g2, ym - 40, 22,
      o.every_days ? K.t('copie {f}', { f: jours(o.every_days) }) : K.t('non prévue'), o.immutable_required ? K.t('immuable') : null);
    // PCA par-dessus : le lien des bandes passe sous les boîtes
    const yh = Y - 28;
    lien(3, 'vm', 'replique', `M${X[0] + BW / 2},${Y} V${yh} H${X[3] + BW / 2} V${Y}`, repEtat, (X[1] + X[2] + BW) / 2, yh - 10, 60,
      pca.requested ? K.t('PCA : réplique toutes les {m} min', { m: pca.rpo_minutes }) : K.t('PCA en option (non demandé)'));
    const yt = Y2 + BH / 2, gt = (X[1] + BW / 2 + X[2]) / 2;
    const jourCopie = ['le lundi', 'le mardi', 'le mercredi', 'le jeudi', 'le vendredi', 'le samedi', 'le dimanche'][pol.weekday || 0];
    lien(4, 'depot', 'bande', `M${X[1] + BW / 2},${Y + BH} V${yt} H${X[2]}`, tpEtat, gt, yt - 12, 30,
      tp ? K.t('copie GFS {j}', { j: K.t(jourCopie) }) : K.t('non prévue'));
    svg.append(el('text', { x: gt, y: yt + 24, class: 'lab', 'text-anchor': 'middle' },
      cut(tp ? (tp.keep_until ? K.t('gardée jusqu\'au {d}', { d: jour(tp.keep_until) }) : K.t('aucune copie')) : K.t('(règle 3-2-1-1-0)'), 30)));
    // ---------------------------------------------------------------- bandeau : RTO, dernier test, 3-2-1-1-0, note
    const by = 440;
    svg.append(el('rect', { x: 10, y: by, width: W - 20, height: 90, rx: 4, class: 'bx-zone' }));
    const rto = st.rto;
    const t = d.last_test;
    const ligne = (x, y, etat, texte) => [el('circle', { cx: x + 6, cy: y - 5, r: 6, class: cls(etat) }), el('text', { x: x + 20, y, class: 't' }, cut(texte, 56))];
    K.add(svg, ...ligne(26, by + 34, rto ? rto.state : 'off', K.t('RTO visé {r}', { r: heures(d.rto_hours) }) + ' · ' + K.t(rto ? rto.detail : 'RTO non mesuré')),
      ...ligne(26, by + 64, t ? (t.ok ? 'ok' : 'ko') : 'ko', t ? K.t('Dernier test : {d} ({r})', { d: K.date(t.at), r: K.t(t.ok ? 'réussi' : 'échec') }) : K.t('Aucun test de restauration')));
    const rx = 600;
    svg.append(el('text', { x: rx, y: by + 22, class: 'z' }, K.t('Règle 3-2-1-1-0')));
    (d.rule_32110 || []).forEach((r, i) => {
      const x = rx + i * 52;
      svg.append(el('g', {}, el('title', {}, K.t(r.label) + (r.missing ? ' : ' + K.t(r.missing) : '')),
        el('rect', { x, y: by + 32, width: 44, height: 44, rx: 4, class: 'chip-r ' + (r.ok ? 'ok' : 'ko') }),
        el('text', { x: x + 22, y: by + 61, class: 'chip-t', 'text-anchor': 'middle' }, r.key === '1i' ? '1' : r.key)));
    });
    const sc = (d.conformity || {}).score || 0, cx = W - 70, cy = by + 45, R = 30, C = 2 * Math.PI * R;
    svg.append(el('text', { x: cx - 44, y: by + 50, class: 'z', 'text-anchor': 'end' }, K.t('Conformité')),
      el('circle', { cx, cy, r: R, class: 'g-tr' }),
      el('circle', { cx, cy, r: R, class: 'g-v ' + (sc >= 85 ? 'ok' : sc >= 50 ? 'warn' : 'ko'), 'stroke-dasharray': C.toFixed(1), 'stroke-dashoffset': (C * (1 - sc / 100)).toFixed(1), transform: `rotate(-90 ${cx} ${cy})` }),
      el('text', { x: cx, y: cy + 6, class: 'nom', 'text-anchor': 'middle' }, sc + ' %'));
    return h('div', { class: 'live-schema reprise-schema' }, svg);
  };

  /* Contrôles de conformité et règle 3-2-1-1-0 (liste lisible sous le schéma). */
  function checksList(d) {
    const row = (state, label, detail) => h('li', { class: state === 'ok' ? 'ok' : state === 'na' ? 'off' : 'ko' },
      K.icon(state === 'ok' ? 'circle-check' : state === 'warn' ? 'triangle-alert' : state === 'na' ? 'circle-minus' : 'circle-x'), h('span', {}, K.t(label)), h('span', { class: 'muted' }, K.t(detail || '')));
    return h('div', { class: 'grid reprise-lists' },
      h('div', {}, h('div', { class: 'label-upper' }, 'Contrôles de la note'), h('ul', { class: 'verif-steps' }, (d.conformity.checks || []).map((c) => row(c.state, c.label, c.detail)))),
      h('div', {}, h('div', { class: 'label-upper' }, 'Règle 3-2-1-1-0'), h('ul', { class: 'verif-steps' }, (d.rule_32110 || []).map((r) => row(r.ok ? 'ok' : 'ko', r.label, r.ok ? (r.detail || '') : r.missing)))));
  }

  /* Schéma de reprise d'une VM dans une fenêtre large, avec ses contrôles. */
  K.repriseModal = function (d) {
    const m = K.modal(K.t('Schéma de reprise de {n}', { n: d.name }), h('div', {},
      h('div', { class: 'btn-row' }, K.niveauPill(d.level), scorePill(d.conformity.score), d.folder ? h('span', { class: 'muted' }, d.folder) : null),
      K.repriseSchema(d), checksList(d)), [{ label: 'Fermer', kind: 'btn-ghost' }], { wide: true, icon: 'life-buoy', tone: 'protect' });
    m.box.classList.add('modal-schema');
    return m;
  };

  /* ================================================================== panneau « Reprise » d'une VM (détail de la VM) */
  K.repriseVmPanel = function (uuid) {
    const box = h('div', {}, K.loading());
    const draw = async () => {
      let d;
      try { d = await K.get('/api/v1/reprise/vms/' + enc(uuid)); } catch (e) { K.clear(box).append(K.note(e.detail || e.message, 'danger')); return; }
      K.add(K.clear(box),
        h('div', { class: 'btn-row' }, K.niveauPill(d.level), scorePill(d.conformity.score), d.pca.requested ? K.pill('PCA demandé', 'info', 'server') : K.pill('PRA', 'off', 'life-buoy'),
          d.exception ? K.pill(K.t('exception : {n} jusqu\'au {d}', { n: LIB[d.exception.level], d: jour(d.exception.until) }), 'warn', 'clock') : null),
        d.exception ? h('p', { class: 'muted' }, K.t('Motif : {m}', { m: d.exception.reason })) : null,
        // le schéma (texte ≥ 12 px, 1120 px de large) s'ouvre dans une fenêtre large : le panneau de détail est étroit
        h('div', { class: 'btn-row' }, K.btn('Schéma de reprise', () => K.repriseModal(d), 'btn-sm', {}, 'waypoints')),
        checksList(d),
        K.pcaVmBlock ? K.pcaVmBlock(d, draw) : null,
        d.offsite && d.offsite.kind ? (() => { const x = K.dsection('Copies hors site', 'earth', K.offsiteCopies(uuid, { compact: true })); x.classList.add('kc-vm'); return x; })() : null,
        d.tape && K.tapeVmCopies ? (() => {
          const tp = d.tape;
          const x = K.dsection('Copies sur bande', 'cassette-tape',
            h('div', { class: 'btn-row' }, K.pill(tp.library.name, 'info', 'cassette-tape'),
              tp.last_copy ? K.pill(K.t('dernière : {a}', { a: K.ago(tp.last_copy) }), 'ok', 'clock') : K.pill('aucune copie', 'danger', 'clock'),
              tp.worm ? K.pill('WORM', 'acc', 'lock') : null, tp.in_vault ? K.pill('au coffre', 'acc', 'lock') : null,
              tp.verify_failed ? K.pill(K.t('{n} relecture(s) en échec', { n: tp.verify_failed }), 'danger', 'circle-x') : null),
            K.tapeVmCopies(uuid, draw));
          x.classList.add('kc-vm'); return x;
        })() : null,
        K.reipVmBlock ? K.reipVmBlock(uuid, draw) : null,
        K.can('operator') ? h('div', { class: 'btn-row' },
          d.vm.vcenter_id && !uuid.startsWith('pve-') && !uuid.startsWith('hv-') ? K.btn('Niveau…', () => K.assignLevel({ kind: 'vm', ref: d.vm.moid, label: d.name, vcenter_id: d.vm.vcenter_id, level: d.level }, draw), 'btn-sm', {}, 'medal') : null,
          d.level && K.can('admin') ? K.btn('PCA…', () => editPca(d, draw), 'btn-sm', {}, 'server') : null,
          d.level && d.level !== 'bronze' && !d.exception && K.can('admin') ? K.btn('Exception…', () => editException(d, draw), 'btn-sm', {}, 'clock') : null,
          d.exception && K.can('admin') ? K.btn('Retirer l\'exception', async () => { await K.put('/api/v1/reprise/vms/' + enc(uuid), { clear_exception: true }); K.toast('Exception retirée.', 'ok'); draw(); }, 'btn-sm btn-ghost', {}, 'undo-2') : null) : null);
    };
    draw();
    return box;
  };

  function editPca(d, after) {
    const on = K.check('Demander le PCA pour cette VM (réplique sur le site B)', !!d.pca.requested, { disabled: d.level === 'platinum' }, d.level === 'platinum' ? 'Toujours demandé en Platinum.' : d.level === 'gold' ? 'Proposé coché en Gold.' : '');
    const rep = d.pca.replica;
    const cible = K.can('admin') && d.vm && d.vm.vcenter_id && !/^(pve|hv)-/.test(d.uuid);
    K.modal(K.t('PCA de {n}', { n: d.name }), h('div', { class: 'form' },
      K.note(K.t('Le PCA réplique la VM sur un second hôte ou site toutes les {m} min. Sans cible, la VM reste en PRA seul (sauvegarde et copie hors site).', { m: d.pca.rpo_minutes || 15 }), 'info'),
      on.el,
      rep ? K.summary([['Réplique', rep.replica_name || '—'], ['État', K.t(REP_ETAT[rep.state] || rep.state)]])
        : K.note(K.t(cible ? 'Aucune cible définie : « Définir la cible… » choisit l\'hôte, le datastore et les réseaux du site B.' : 'Aucune cible définie : un administrateur la choisit dans Reprise, Réplique PCA.'), 'warn')), [
      cible && (!rep || rep.state === 'inventoriee' || rep.state === 'migree') ? { label: rep ? 'Modifier la cible…' : 'Définir la cible…', kind: 'btn-ghost left', icon: 'server', action: () => {
        K.pcaTarget(Object.assign({ vm_uuid: d.uuid, vm_name: d.name, vcenter_id: d.vm.vcenter_id, target: d.pca.target || {} }, rep || {}), after);
      } } : null,
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        await K.put('/api/v1/reprise/vms/' + enc(d.uuid), { pca: d.level === 'platinum' ? true : on.input.checked });
        K.toast('PCA enregistré.', 'ok'); after();
      } }].filter(Boolean), { icon: 'server', tone: 'protect' });
  }

  function editException(d, after) {
    const plus = NIVEAUX.slice(0, NIVEAUX.indexOf(d.level));
    const lv = K.select(plus.map((n) => [n, LIB[n]]), plus[plus.length - 1]);
    const motif = K.input({ maxlength: 200 });
    const fin = K.input({ type: 'date', min: new Date(Date.now() + 86400000).toISOString().slice(0, 10), max: new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10) });
    K.modal(K.t('Exception pour {n}', { n: d.name }), h('div', { class: 'form' },
      K.note('La VM suit le niveau choisi (sauvegardes et objectifs) jusqu\'à la date de fin, puis revient d\'elle-même à son niveau. L\'exception figure dans le rapport PRA/PCA.', 'info'),
      h('div', { class: 'form-grid' }, K.field('Niveau temporaire', lv), K.field('Date de fin', fin)), K.field('Motif', motif, 'Obligatoire : 3 à 200 caractères (ex. migration de la baie).')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        if (!fin.value) { K.toast('Choisir la date de fin.', 'error'); return true; }
        const until = Math.floor(new Date(fin.value + 'T23:59:00').getTime() / 1000);
        await K.put('/api/v1/reprise/vms/' + enc(d.uuid), { exception: { level: lv.value, reason: motif.value.trim(), until } });
        K.toast('Exception enregistrée.', 'ok'); after();
      } }], { icon: 'clock', tone: 'protect' });
  }

  /* ================================================================== attribuer un niveau (VM, dossier, étiquette, règle sur le nom) */
  const KIND = { folder: ['Dossier ou centre de données', 'folder'], pool: ['Pool de ressources', 'layers'], tag: ['Étiquette vCenter', 'tag'], name: ['Règle sur le nom', 'search'], vm: ['VM', 'monitor'] };
  const POOL = { cluster: 'cluster (pool racine)', pool: 'pool de ressources', vapp: 'vApp' };
  K.assignLevel = async function (preset, after) {
    preset = preset || {};
    const [vcs, lvls] = await Promise.all([K.get('/api/v1/vcenters'), K.get('/api/v1/reprise/levels')]);
    if (!vcs.length) { K.toast('Ajouter d\'abord un vCenter.', 'warn'); K.go('vcenters'); return; }
    const L = {}; for (const l of lvls) L[l.level] = l;
    let level = preset.level || 'silver', kind = preset.kind || 'folder';
    const vc = K.select(vcs.map((v) => [v.id, v.host]), preset.vcenter_id || vcs[0].id);
    const resume = (l) => K.t('toutes les {f} h · RPO {r} · RTO {t}', { f: l.frequency_hours, r: heures(l.rpo_hours), t: heures(l.rto_hours) });
    const pcaBox = h('div');
    const warn = h('div');
    const est = h('div', { class: 'estimate' });
    const pca = K.check('Demander le PCA (réplique sur le site B)', false);
    const drawLevel = () => {
      const l = L[level];
      pca.input.checked = level === 'platinum' || !!l.pca;
      pca.input.disabled = level === 'platinum';
      K.clear(pcaBox).append(kind === 'vm' ? pca.el : K.note(K.t(level === 'platinum' ? 'Platinum : PCA demandé pour chaque VM.' : l.pca ? 'Ce niveau propose le PCA coché pour chaque VM (modifiable VM par VM).' : 'PCA en option, à demander VM par VM.'), 'info'));
      K.add(K.clear(warn), l.truncate_sql ? K.note(h('div', {}, h('strong', {}, K.t('Ce niveau tronque les journaux SQL Server après chaque sauvegarde réussie : à n\'utiliser que si kastel est le seul à sauvegarder SQL Server sur ces VM (la chaîne des sauvegardes de journaux de tout autre outil est cassée).')))
        , 'warn') : null);
      estimate();
    };
    const lvl = K.choices(NIVEAUX.map((n) => ({ value: n, icon: 'medal', title: LIB[n], text: resume(L[n]), tone: 'protect' })), level, (x) => { level = x; drawLevel(); });
    const kinds = K.choices(Object.entries(KIND).map(([k, [t, i]]) => ({ value: k, icon: i, title: K.t(t), tone: 'protect' })), kind, (x) => { kind = x; load(); drawLevel(); });
    const filt = K.input({ type: 'search', 'aria-label': 'Filtrer la liste' });
    const motif = K.input({ maxlength: 100, 'aria-label': 'Motif sur le nom' });
    const pick = h('div', { class: 'pick' });
    let items = [];
    const sel = () => { if (kind === 'name') return motif.value.trim() ? { ref: motif.value.trim(), label: motif.value.trim() } : null; const r = pick.querySelector('input:checked'); return r ? { ref: r.value, label: r.dataset.label } : null; };
    let timer = null;
    const estimate = () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const s = sel();
        if (!s) { K.clear(est); return; }
        if (kind === 'tag') { K.clear(est).append(K.note('Estimation non disponible pour une étiquette : ses VM sont connues au prochain inventaire du vCenter.', 'info')); return; }
        try {
          const e = await K.post('/api/v1/reprise/estimate', { level, vcenter_id: vc.value, kind, ref: s.ref });
          K.clear(est).append(h('div', { class: 'label-upper' }, 'Estimation avant validation'), K.summary([
            ['VM visées', String(e.vms) + (e.unknown ? ' ' + K.t('(dont {n} sans historique)', { n: e.unknown }) : '')],
            ['Espace dans le dépôt', e.vms > e.unknown ? '≈ ' + K.bytes(e.space_bytes) : '—'],
            ['Vers le site distant', e.offsite_per_day_bytes ? K.t('≈ {b} par jour ({m} Mbit/s en moyenne)', { b: K.bytes(e.offsite_per_day_bytes), m: K.num(e.offsite_mbps, 2) }) : K.t('aucune copie')],
            ['Charge sur la production', K.t('{s} snapshots par jour · ≈ {b} lus par jour', { s: e.snapshots_per_day, b: K.bytes(e.read_per_day_bytes) })],
            ['Points gardés par VM', String(e.points_kept)]]));
        } catch (er) { K.clear(est).append(K.note(er.detail || er.message, 'warn')); }
      }, 250);
    };
    const draw = () => {
      srch.hidden = kind === 'name';
      if (kind === 'name') { K.clear(pick).append(K.field('Motif sur le nom des VM', motif, 'Jokers * et ?, sans casse (ex. sql-*).')); return; }
      const f = filt.value.trim().toLowerCase();
      K.add(K.clear(pick), items.filter((x) => !f || x.label.toLowerCase().includes(f)).slice(0, 400).map((x) => h('label', {},
        h('input', { type: 'radio', name: 'obj', value: x.ref, checked: x.ref === preset.ref, dataset: { label: x.label }, onchange: estimate }), K.icon(KIND[kind][1], 'ico-sm'), x.label, x.sub ? h('span', { class: 'sub' }, x.sub) : null)));
      if (!items.length) pick.append(h('p', { class: 'muted' }, 'Aucun objet.'));
    };
    const load = async () => {
      if (kind === 'name') { draw(); return; }
      K.clear(pick).append(K.loading());
      try {
        if (kind === 'folder') items = (await K.get('/api/v1/vcenters/' + enc(vc.value) + '/folders')).map((x) => ({ ref: x.moid, label: x.path, sub: K.t(x.kind === 'datacenter' ? 'centre de données' : 'dossier') }));
        else if (kind === 'pool') items = (await K.get('/api/v1/vcenters/' + enc(vc.value) + '/pools')).map((x) => ({ ref: x.moid, label: x.path, sub: K.t(POOL[x.kind] || x.kind) }));
        else if (kind === 'tag') items = (await K.get('/api/v1/vcenters/' + enc(vc.value) + '/tags')).filter((t) => t.category !== 'kastel-sla').map((x) => ({ ref: x.id, label: x.category + ' / ' + x.name, sub: '' }));
        else items = (await K.get('/api/v1/vms')).filter((x) => x.vcenter_id === vc.value).map((x) => ({ ref: x.moid, label: x.name, sub: x.sla_name ? 'SLA ' + x.sla_name : '' }));
      } catch (e) { items = []; K.clear(pick).append(K.note(e.detail || e.message, 'danger')); return; }
      draw(); estimate();
    };
    // .search est prévu pour une barre d'outils (flex: 0 1 320px) : hauteur naturelle dans le formulaire en colonne
    const srch = h('div', { class: 'search', style: 'flex: none' }, K.icon('search'), filt);
    motif.addEventListener('input', estimate);
    filt.addEventListener('input', draw);
    vc.addEventListener('change', load);
    K.modal('Attribuer un niveau de service', h('div', { class: 'form' },
      h('div', { class: 'label-upper' }, 'Niveau'), lvl, warn,
      h('div', { class: 'label-upper' }, 'Objet'), K.field('vCenter', vc), kinds,
      h('p', { class: 'field-hint prio' }, K.icon('list-ordered', 'ico-sm'), ' ', K.t('Priorité quand plusieurs affectations visent une VM : VM > étiquette > règle de nom > pool > dossier.')),
      srch, pick, pcaBox, est), [
      preset.level ? { label: 'Retirer le niveau', kind: 'btn-ghost left', icon: 'unlink', action: async () => {
        const s = sel(); if (!s) { K.toast('Choisir un objet.', 'error'); return true; }
        await K.post('/api/v1/reprise/assign', { level: null, vcenter_id: vc.value, kind, ref: s.ref, label: s.label });
        K.toast('Niveau retiré.', 'ok'); if (after) after(); else K.refresh();
      } } : null,
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Attribuer', kind: 'btn-primary', icon: 'check', action: async () => {
        const s = sel(); if (!s) { K.toast('Choisir un objet.', 'error'); return true; }
        const r = await K.post('/api/v1/reprise/assign', { level, vcenter_id: vc.value, kind, ref: s.ref, label: s.label, pca: kind === 'vm' ? pca.input.checked : null });
        K.toast(K.t('Niveau {n} attribué : {p} VM protégées.', { n: LIB[level], p: r.sync.protected }), 'ok');
        if (after) after(); else K.refresh();
      } }].filter(Boolean), { wide: true, icon: 'medal', tone: 'protect' });
    drawLevel(); load();
  };

  /* ================================================================== fenêtres d'interdiction */
  async function editWindows() {
    const cur = (await K.get('/api/v1/reprise/windows')).windows;
    const list = h('div', { class: 'form' });
    const rows = [];
    const add = (w) => {
      w = w || { name: '', days: [0, 1, 2, 3, 4], start: '22:00', end: '02:00', levels: [] };
      const name = K.input({ value: w.name, maxlength: 60, 'aria-label': 'Nom de la fenêtre' });
      const start = K.input({ type: 'time', value: w.start }), end = K.input({ type: 'time', value: w.end });
      const days = JOURS.map((j, i) => K.check(j, w.days.includes(i)));
      const lv = NIVEAUX.map((n) => K.check(LIB[n], w.levels.includes(n)));
      const row = h('div', { class: 'window-row' },
        h('div', { class: 'form-grid' }, K.field('Nom', name), K.field('Début', start), K.field('Fin', end)),
        h('div', { class: 'btn-row' }, h('span', { class: 'muted' }, K.t('Jours')), days.map((d) => d.el)),
        h('div', { class: 'btn-row' }, h('span', { class: 'muted' }, K.t('Niveaux (aucun : tous)')), lv.map((d) => d.el)),
        K.btn('Retirer', () => { row.remove(); rows.splice(rows.indexOf(r), 1); }, 'btn-sm btn-ghost', {}, 'trash-2'));
      const r = { row, get: () => ({ name: name.value.trim(), start: start.value, end: end.value, days: days.map((d, i) => d.input.checked ? i : -1).filter((i) => i >= 0), levels: NIVEAUX.filter((n, i) => lv[i].input.checked) }) };
      rows.push(r); list.append(row);
    };
    cur.forEach(add);
    K.modal('Fenêtres d\'interdiction', h('div', {},
      K.note('Aucune sauvegarde ni aucun test ne démarre dans une fenêtre (paie, traitements de nuit). La VM ne sort pas de son niveau : la durée de la fenêtre s\'ajoute à la tolérance du RPO. Une fenêtre qui passe minuit appartient au jour de son début.', 'info'),
      list, K.btn('Ajouter une fenêtre', () => add(), 'btn-sm', {}, 'plus')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        await K.put('/api/v1/reprise/windows', { windows: rows.map((r) => r.get()) });
        K.toast('Fenêtres enregistrées.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'clock', tone: 'protect' });
  }

  /* ================================================================== feuille imprimable (rapport, runbook) → PDF par le navigateur */
  function feuille(titre, ...kids) {
    const fermer = () => { s.remove(); document.body.classList.remove('printing'); };
    const s = h('div', { class: 'kastel print-sheet', role: 'document' },
      h('div', { class: 'print-bar no-print' }, K.btn('Imprimer / PDF', () => window.print(), 'btn-primary', {}, 'printer'), K.btn('Fermer', fermer, 'btn-ghost', {}, 'x')),
      h('header', { class: 'print-head' }, h('img', { src: '/static/logo-clair.svg', alt: '' }), h('div', {}, h('h1', {}, titre),
        h('div', { class: 'muted' }, (K.setup && K.setup.hostname ? K.setup.hostname + ' · ' : '') + K.t('édité le {d}', { d: K.date(Math.floor(Date.now() / 1000)) })))),
      kids);
    document.body.classList.add('printing');
    document.body.append(s);
    return s;
  }

  async function rapport() {
    const r = await K.get('/api/v1/reprise/report');
    const exc = r.vms.filter((v) => v.exception);
    feuille(K.t('Rapport PRA / PCA'),
      h('h2', {}, K.t('Niveaux de service')),
      K.table([{ label: 'Niveau', render: (l) => LIB[l.level] }, { label: 'Sauvegarde', render: (l) => K.t('toutes les {f} h', { f: l.frequency_hours }) },
        { label: 'Rétention', render: (l) => K.t('{d} jours', { d: l.retention_days }) + (l.keep_monthly ? ' + ' + l.keep_monthly + ' ' + K.t('mensuels') : '') + (l.keep_yearly ? ' + ' + l.keep_yearly + ' ' + K.t('annuels') : '') },
        { label: 'RPO / RTO visés', render: (l) => heures(l.rpo_hours) + ' / ' + heures(l.rto_hours) }, { label: 'Copie hors site', render: (l) => jours(l.offsite_every_days) + (l.offsite_immutable ? ' · ' + K.t('immuable') : '') },
        { label: 'PCA', render: (l) => l.level === 'platinum' ? K.t('toujours') : l.pca ? K.t('proposé coché') : K.t('en option') }, { label: 'VM', render: (l) => String(l.vms) }], r.levels, { compact: true }),
      h('h2', {}, K.t('Machines virtuelles')),
      K.table([{ label: 'VM', key: 'name' }, { label: 'Dossier', key: 'folder' }, { label: 'Niveau', render: (v) => v.level ? LIB[v.level] : (v.sla ? K.t('SLA {n}', { n: v.sla.name }) : K.t('aucun')) },
        { label: 'Note', render: (v) => v.sla ? v.conformity.score + ' %' : '—' }, { label: 'Dernier point', render: (v) => v.last_point ? K.date(v.last_point) : '—' },
        { label: 'Dernier test', render: (v) => v.last_test ? K.date(v.last_test.at) + ' · ' + K.t(v.last_test.ok ? 'réussi' : 'échec') : '—' },
        { label: 'PCA', render: (v) => v.pca.requested ? K.t('demandé') : '—' },
        { label: 'Manques', render: (v) => [...v.conformity.checks.filter((c) => c.state === 'ko').map((c) => K.t(c.label)), ...v.rule_32110.filter((x) => !x.ok).map((x) => K.t(x.missing))].join(' · ') || '—' }],
      r.vms, { compact: true }),
      h('h2', {}, K.t('Exceptions')),
      exc.length ? K.table([{ label: 'VM', key: 'name' }, { label: 'Niveau temporaire', render: (v) => LIB[v.exception.level] }, { label: 'Jusqu\'au', render: (v) => K.date(v.exception.until) },
        { label: 'Motif', render: (v) => v.exception.reason }, { label: 'Par', render: (v) => v.exception.actor }], exc, { compact: true }) : h('p', {}, K.t('Aucune exception.')),
      h('h2', {}, K.t('Plans de reprise')),
      K.table([{ label: 'Plan', key: 'name' }, { label: 'VM', render: (p) => String(p.steps.length) }, { label: 'Dernier test', render: (p) => p.last_test ? K.date(p.last_test) + ' · ' + K.t(p.last_test_ok ? 'réussi' : 'échec') : K.t('jamais') },
        { label: 'RTO mesuré', render: (p) => p.last_rto_s !== null && p.last_rto_s !== undefined ? K.span(p.last_rto_s) : '—' }, { label: 'RTO visé', render: (p) => p.rto_target_s ? K.span(p.rto_target_s) : '—' }], r.plans, { compact: true, empty: 'Aucun plan de reprise.' }),
      h('h2', {}, K.t('Fenêtres d\'interdiction')),
      r.windows.length ? K.table([{ label: 'Fenêtre', key: 'name' }, { label: 'Jours', render: (w) => w.days.map((d) => K.t(JOURS[d])).join(' ') }, { label: 'Heures', render: (w) => w.start + ' – ' + w.end },
        { label: 'Niveaux', render: (w) => w.levels.length ? w.levels.map((n) => LIB[n]).join(', ') : K.t('tous') }], r.windows, { compact: true }) : h('p', {}, K.t('Aucune fenêtre.')),
      h('p', { class: 'muted' }, K.t('Note de conformité : RPO tenu et prouvé, test de restauration récent, copie hors site, immuabilité, RTO mesuré, PCA si demandé. Référentiels : ISO 27001 (A.5.30, A.8.13, A.8.14), NIS2 (article 21, continuité des activités).')));
  }

  function runbook(p) {
    const gr = {}; for (const s of p.steps) (gr[s.order] = gr[s.order] || []).push(s);
    const nom = {}; for (const s of p.steps) nom[s.vm_uuid] = s.vm_name;
    const c = p.target || {};
    feuille(K.t('Runbook : {n}', { n: p.name }),
      p.description ? h('p', {}, document.createTextNode(p.description)) : null,
      K.summary([['Cible', [c.host, c.datastore, c.network].filter(Boolean).join(' · ') || K.t('emplacement d\'origine')], ['Nom des VM reprises', K.t('nom d\'origine + « {s} »', { s: c.suffix === undefined ? '-pra' : c.suffix })],
        ['Dernier test', p.last_test ? K.date(p.last_test) + ' · ' + K.t(p.last_test_ok ? 'réussi' : 'échec') : K.t('jamais')], ['RTO mesuré', p.last_rto_s !== null && p.last_rto_s !== undefined ? K.span(p.last_rto_s) : '—'], ['RTO visé', p.rto_target_s ? K.span(p.rto_target_s) : '—']]),
      h('ol', { class: 'runbook' },
        h('li', {}, K.t('Déclarer l\'incident, prévenir les responsables et confirmer la décision de reprise.')),
        h('li', {}, K.t('Vérifier que la cible est joignable et que le dépôt est monté (kastel, Dépôts).')),
        Object.keys(gr).sort((a, b) => a - b).map((o, gi) => h('li', {}, h('b', {}, K.t('Groupe {g}', { g: gi + 1 })), h('ul', {}, gr[o].map((s) => h('li', {},
          K.t('Restaurer et démarrer {v}', { v: s.vm_name }), s.delay_s ? ' · ' + K.t('attendre {d} s avant', { d: s.delay_s }) : '',
          s.depends_on.length ? ' · ' + K.t('après {d}', { d: s.depends_on.map((x) => nom[x] || x).join(', ') }) : '',
          s.ip ? h('div', { class: 'runbook-ip' }, K.t('Adresse à appliquer : {a}/{p}', { a: s.ip.address, p: s.ip.prefix }) + (s.ip.gateway ? ' · ' + K.t('passerelle {g}', { g: s.ip.gateway }) : '') + (s.ip.dns && s.ip.dns.length ? ' · DNS ' + s.ip.dns.join(', ') : '')) : null,
          h('div', { class: 'muted' }, K.t('Contrôle : démarrage, outils invités, service applicatif.'))))))),
        h('li', {}, K.t('Contrôler l\'application de bout en bout, puis noter l\'heure de fin (RTO réel).')),
        h('li', {}, K.t('Après le retour à la normale : sauvegarder les VM reprises et retirer celles qui ne servent plus.'))));
  }

  /* ================================================================== page « Reprise » : vue globale par dossier */
  function levelBar(levels, total) {
    const order = [...NIVEAUX, 'custom', 'none'];
    const bar = h('div', { class: 'stack-bar', role: 'img', 'aria-label': K.t('VM par niveau') });
    for (const k of order) {
      const n = levels[k] || 0;
      if (!n) continue;
      const seg = h('span', { class: 'seg lvl-seg-' + k, title: K.t(LIB[k]) + ' : ' + n });
      seg.style.flexGrow = String(n); bar.append(seg);
    }
    if (!total) bar.append(h('span', { class: 'seg seg-off' }));
    return h('div', {}, bar, h('div', { class: 'stack-legend' }, order.map((k) => h('span', {}, h('i', { class: 'lvl-seg-' + k }), K.t(LIB[k]), ' ', h('b', {}, String(levels[k] || 0))))));
  }
  function totaux(f) {
    return h('div', {}, levelBar(f.levels, f.vms),
      h('div', { class: 'kpis kpis-reprise' },
        K.kpi('protect', 'monitor', String(f.vms), 'VM'),
        K.kpi('protect', 'gauge', f.score === null ? '—' : f.score + ' %', 'note moyenne'),
        K.kpi('danger', 'triangle-alert', String(f.failing), 'VM en défaut (note < 50 %)'),
        K.kpi('dashboard', 'clock', String(f.rpo_ko), 'RPO non tenu'),
        K.kpi('activity', 'badge-check', String(f.untested), 'sans test réussi récent'),
        K.kpi('infra', 'server', String(f.pca), 'PCA demandé'),
        K.kpi('system', 'clock', String(f.exceptions), 'exceptions en cours')));
  }

  K.pages.reprise = {
    title: 'Reprise',
    async render(el) {
      const v = await K.get('/api/v1/reprise/folders');
      const t = v.total;
      el.append(K.pageHead(null, 'Niveaux de service, PRA et PCA : chaque VM a un niveau (Bronze, Silver, Gold, Platinum), un schéma de reprise et une note de conformité. Vue globale par dossier, sans liste VM par VM.',
        [K.can('operator') ? K.btn('Attribuer un niveau…', () => K.assignLevel(), 'btn-primary', {}, 'medal') : null,
          K.btn('Rapport PRA / PCA', rapport, '', {}, 'printer'),
          K.can('admin') ? K.btn('Fenêtres d\'interdiction…', editWindows, '', {}, 'clock') : null],
        { stats: [[null, String(t.vms), 'VM'], [null, t.score === null ? '—' : t.score + ' %', 'note moyenne'], [null, String(t.levels.none), 'sans niveau'], [null, String(t.failing), 'en défaut']] }));
      el.append(K.tabs(K.REPRISE_TABS, 'reprise'));
      if (t.levels.none) el.append(K.note(K.t('{n} VM sans niveau de service : attribuer un niveau au dossier, à une étiquette ou par une règle sur le nom.', { n: t.levels.none }), 'warn'));
      el.append(K.card('Toute l\'infrastructure', totaux(t), null, 'layers'));
      const depth = (p) => p.split('/').length - 1;
      K.master(el, {
        search: true,
        filters: [{ key: 'bad', label: 'En défaut', icon: 'triangle-alert', test: (f) => f.failing > 0 }, { key: 'none', label: 'Sans niveau', icon: 'circle-minus', test: (f) => f.levels.none > 0 }],
        groups: [{ key: 'd', title: 'Dossiers', icon: 'folder-tree', items: v.folders, id: (f) => f.path, cols: 3,
          empty: K.empty('folder-tree', 'Aucun dossier', 'Les dossiers apparaissent après l\'inventaire des vCenter, de Proxmox VE et de Hyper-V.', null, true),
          row: (f) => ({ icon: depth(f.path) ? 'folder' : 'building-2', tone: 'protect', name: '\u00a0'.repeat(depth(f.path) * 3) + f.path.split('/').pop(), sub: f.path,
            cols: [['VM', String(f.vms)], ['Note', scorePill(f.score)], ['En défaut', String(f.failing)]],
            end: [f.levels.none ? K.pill(K.t('{n} sans niveau', { n: f.levels.none }), 'warn') : null] }) }],
        detail(f) {
          return { icon: 'folder', tone: 'protect', title: f.path.split('/').pop(), sub: f.path, status: [scorePill(f.score)],
            body: totaux(f),
            actions: K.can('operator') ? [K.btn('Attribuer un niveau…', () => K.assignLevel({ kind: 'folder' }), 'btn-primary', {}, 'medal')] : null };
        },
      });
      K.autoRefresh(60000);
    }
  };

  /* ================================================================== page « Niveaux de service » */
  async function editLevel(l, repos, cibles, libs) {
    const d = l.defaults;
    const n = (k, min, max) => K.input({ type: 'number', min, max, value: l[k] });
    const f = { frequency_hours: n('frequency_hours', 1, 744), retention_days: n('retention_days', 1, 3650), keep_monthly: n('keep_monthly', 0, 120), keep_yearly: n('keep_yearly', 0, 30),
      offsite_every_days: n('offsite_every_days', 0, 31), offsite_keep_days: n('offsite_keep_days', 1, 3650), rpo_hours: n('rpo_hours', 1, 744), rto_hours: n('rto_hours', 1, 744), verify_every_days: n('verify_every_days', 0, 365),
      plan_test_days: n('plan_test_days', 0, 365), pca_rpo_minutes: n('pca_rpo_minutes', 5, 1440), pca_rto_minutes: n('pca_rto_minutes', 5, 1440) };
    const mode = K.select(Object.entries(CONSIST_LONG), l.app_consistency);
    const vss = K.select([['copy', 'Copie (VSS_BT_COPY) : historique des applications inchangé'], ['full', 'Complète (VSS_BT_FULL) : la sauvegarde est enregistrée par les applications']], l.vss_type);
    const trunc = K.check('Tronquer les journaux SQL Server après une sauvegarde réussie', l.truncate_sql);
    // journaux SQL Server sauvegardés par kastel (0.6.4) : exclusifs de la troncature ; RPO SQL à part du RPO des points
    const logs = K.check('Journaux SQL sauvegardés par kastel (restauration d\'une base à une heure précise)', !!l.sql_logs, {}, K.t('valeur livrée : {v}', { v: K.t(d.sql_logs ? 'oui' : 'non') }));
    const lmin = n('sql_log_minutes', 5, 60), lret = n('sql_log_retention_days', 1, 365);
    const logsBox = h('div', { class: 'form-grid' }, K.field('Journal toutes les (minutes) = RPO SQL', lmin, K.t('valeur livrée : {v}', { v: d.sql_log_minutes })),
      K.field('Conservation des journaux (jours)', lret, K.t('valeur livrée : {v}', { v: d.sql_log_retention_days })));
    const truncNoteL = K.note(h('div', {}, h('strong', {}, K.t('Troncature SQL : à n\'activer que si kastel est le seul à sauvegarder SQL Server sur ces VM.')),
      h('div', { class: 'muted' }, K.t('Avec « Journaux SQL sauvegardés par kastel », la troncature est inutile : chaque sauvegarde de journal par kastel vide déjà la partie inactive du journal.'))), 'warn');
    const syncSql = () => {
      if (logs.input.checked) trunc.input.checked = false;
      trunc.input.disabled = logs.input.checked;
      logs.input.disabled = trunc.input.checked;
      logsBox.hidden = !logs.input.checked;
    };
    logs.input.addEventListener('change', syncSql); trunc.input.addEventListener('change', syncSql); syncSql();
    const immu = K.check('Copie hors site immuable exigée (Object Lock S3 ou coffre immuable kstore)', l.offsite_immutable);
    const pca = K.check('PCA proposé coché pour chaque VM', l.pca, { disabled: l.level === 'platinum' }, l.level === 'platinum' ? 'Platinum = Gold + PCA : toujours demandé.' : '');
    const rep = K.select([['', K.t('premier dépôt')]].concat(repos.map((r) => [r.id, r.name])), l.repository_id || '');
    const dest = K.select([['', K.t('aucune')]].concat((cibles || []).map((t) => [t.id, K.offsiteTargetLabel(t)])), l.offsite_target_id || '');
    const off = K.select([['', K.t('aucun')]].concat(repos.map((r) => [r.id, r.name + (r.kstore ? ' · ' + K.t(r.kstore.label) : '')])), l.offsite_repository_id || '');
    const hint = (k) => K.t('valeur livrée : {v}', { v: typeof d[k] === 'boolean' ? K.t(d[k] ? 'oui' : 'non') : d[k] });
    // copie sur bandes LTO : bandothèque (vide : pas de copie sur bande) et classes GFS gardées
    const lib = K.select([['', K.t('aucune (pas de copie sur bande)')]].concat((libs || []).map((b) => [b.id, b.name])), l.tape_library_id || '');
    const tw = n('tape_weekly_keep', 0, 520), tm = n('tape_monthly_keep', 0, 240), ty = n('tape_yearly_keep', 0, 30);
    const tday = K.select(JOURS_LONGS.map((j, i) => [i, K.t(j)]), l.tape_weekday === undefined ? 4 : l.tape_weekday);
    const tworm = K.check('Cartouches WORM exigées (jamais réécrites)', !!l.tape_worm, {}, K.t('valeur livrée : {v}', { v: K.t(d.tape_worm ? 'oui' : 'non') }));
    const tapeBox = h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('Hebdomadaires gardées (semaines)', tw, ['0 : aucune.', ' ', hint('tape_weekly_keep')]),
        K.field('Mensuelles gardées (mois)', tm, ['0 : aucune.', ' ', hint('tape_monthly_keep')]), K.field('Annuelles gardées (ans)', ty, ['0 : aucune.', ' ', hint('tape_yearly_keep')])),
      h('div', { class: 'form-grid' }, K.field('Jour de la copie', tday, 'Au plus une copie par semaine, ce jour-là (ou plus tard dans la semaine s\'il est manqué).')),
      tworm.el,
      K.note('La première copie de l\'année est annuelle, la première du mois mensuelle, les autres hebdomadaires ; une classe supérieure vaut pour les inférieures. Chaque classe a ses cartouches.', 'info'));
    const syncTape = () => { tapeBox.hidden = !lib.value; };
    lib.addEventListener('change', syncTape); syncTape();
    K.modal(K.t('Niveau {n}', { n: l.label }), h('div', { class: 'form' },
      h('div', { class: 'label-upper' }, 'Sauvegarde'),
      h('div', { class: 'form-grid' }, K.field('Toutes les (heures)', f.frequency_hours, hint('frequency_hours')), K.field('Cohérence', mode)),
      h('div', { class: 'form-grid' }, K.field('Type de sauvegarde VSS (Windows)', vss), K.field('Dépôt', rep)),
      h('div', { class: 'label-upper' }, 'Journaux SQL Server'), logs.el, logsBox, trunc.el, truncNoteL,
      h('div', { class: 'label-upper' }, 'Rétention'),
      h('div', { class: 'form-grid' }, K.field('Jours', f.retention_days, hint('retention_days')), K.field('Mensuels', f.keep_monthly, hint('keep_monthly')), K.field('Annuels', f.keep_yearly, hint('keep_yearly'))),
      h('div', { class: 'label-upper' }, 'Copie hors site'),
      K.field('Destination de la copie', dest, (cibles || []).length ? 'Copie faite par kastel (Reprise, Copie hors site).' : 'Aucune destination : en ajouter une dans Reprise, Copie hors site.'),
      h('div', { class: 'form-grid' }, K.field('Tous les (jours)', f.offsite_every_days, ['0 : pas de copie hors site.', ' ', hint('offsite_every_days')]), K.field('Conservation (jours)', f.offsite_keep_days, ['De 1 à 3650.', ' ', hint('offsite_keep_days')]),
        K.field('Dépôt hors site', off, 'Dépôt dont les points comptent aussi comme copie hors site.')), immu.el,
      h('div', { class: 'label-upper' }, 'Copie sur bandes LTO'),
      K.field('Bandothèque', lib, (libs || []).length ? 'Copie des points du dépôt sur bande, selon la politique GFS ci-dessous.' : 'Aucune bandothèque : en déclarer une dans Dépôts, Bandothèques.'),
      tapeBox,
      h('div', { class: 'label-upper' }, 'Objectifs et preuves'),
      h('div', { class: 'form-grid' }, K.field('RPO visé (heures)', f.rpo_hours, hint('rpo_hours')), K.field('RTO visé (heures)', f.rto_hours, hint('rto_hours'))),
      h('div', { class: 'form-grid' }, K.field('Test de restauration tous les (jours)', f.verify_every_days, hint('verify_every_days')), K.field('Test du plan de reprise tous les (jours)', f.plan_test_days, ['0 : pas de test planifié.', ' ', hint('plan_test_days')])),
      h('div', { class: 'label-upper' }, 'PCA (option)'), pca.el,
      h('div', { class: 'form-grid' }, K.field('RPO du PCA (minutes)', f.pca_rpo_minutes), K.field('RTO du PCA (minutes)', f.pca_rto_minutes))), [
      { label: 'Valeurs livrées', kind: 'btn-ghost left', icon: 'undo-2', action: async () => { await K.post('/api/v1/reprise/levels/' + l.level + '/reset'); K.toast('Valeurs livrées rétablies.', 'ok'); K.refresh(); } },
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer', kind: 'btn-primary', icon: 'save', action: async () => {
        const b = {}; for (const [k, i] of Object.entries(f)) b[k] = +i.value;
        if (logs.input.checked) Object.assign(b, { sql_log_minutes: +lmin.value, sql_log_retention_days: +lret.value });
        Object.assign(b, { app_consistency: mode.value, vss_type: vss.value, truncate_sql: trunc.input.checked, sql_logs: logs.input.checked, offsite_immutable: immu.input.checked, pca: pca.input.checked,
          repository_id: rep.value || null, offsite_repository_id: off.value || null, offsite_target_id: dest.value || null,
          tape_library_id: lib.value || null, tape_weekly_keep: +tw.value, tape_monthly_keep: +tm.value, tape_yearly_keep: +ty.value, tape_weekday: +tday.value, tape_worm: tworm.input.checked });
        await K.put('/api/v1/reprise/levels/' + l.level, b);
        K.toast(K.t('Niveau {n} enregistré : son SLA est mis à jour.', { n: l.label }), 'ok'); K.refresh();
      } }], { wide: true, icon: 'medal', tone: 'protect' });
  }

  K.pages.niveaux = {
    title: 'Niveaux de service',
    async render(el) {
      const [lv, repos, cibles, libs] = await Promise.all([K.get('/api/v1/reprise/levels'), K.get('/api/v1/repositories'), K.get('/api/v1/reprise/offsite/targets').catch(() => []),
        K.can('operator') ? K.get('/api/v1/tapes/libraries').catch(() => []) : []]);
      const bn = (id) => (libs.find((b) => b.id === id) || {}).name;
      const cn = (id) => cibles.find((t) => t.id === id);
      const rn = (id) => (repos.find((r) => r.id === id) || {}).name;
      el.append(K.pageHead(null, 'Quatre niveaux livrés avec des valeurs par défaut, modifiables. Un niveau est un SLA tenu à jour par kastel ; Platinum = Gold + PCA. Le PCA reste une option, à tous les niveaux.'));
      el.append(K.tabs(K.REPRISE_TABS, 'niveaux'));
      const diff = (l, k) => l[k] !== l.defaults[k] ? h('span', { class: 'badge badge-info', title: K.t('valeur livrée : {v}', { v: String(l.defaults[k]) }) }, K.t('modifié')) : null;
      const ligne = (l, lbl, val, ...keys) => [lbl, h('span', {}, val, ...keys.map((k) => diff(l, k)))];
      el.append(h('div', { class: 'levels-grid' }, lv.map((l) => h('section', { class: 'card level-card lvl-card-' + l.level },
        h('div', { class: 'card-head' }, K.niveauPill(l.level), h('span', { class: 'muted' }, K.plural(l.vms, 'VM', 'VM')),
          K.can('admin') ? h('div', { class: 'card-actions' }, K.btn('Modifier', () => editLevel(l, repos, cibles, libs), 'btn-sm', {}, 'pencil')) : null),
        h('div', { class: 'card-body' }, K.summary([
          ligne(l, 'Sauvegarde', l.frequency_hours === 24 ? K.t('1 fois / 24 h') : K.t('toutes les {f} h', { f: l.frequency_hours }), 'frequency_hours'),
          ligne(l, 'Rétention', K.t('{d} jours', { d: l.retention_days }) + (l.keep_monthly ? ' + ' + l.keep_monthly + ' ' + K.t('mensuels') : '') + (l.keep_yearly ? ' + ' + l.keep_yearly + ' ' + K.t('annuels') : ''), 'retention_days', 'keep_monthly', 'keep_yearly'),
          ligne(l, 'Cohérence applicative', K.t(CONSIST[l.app_consistency]) + (l.truncate_sql ? ' · ' + K.t('journaux SQL tronqués') : ''), 'app_consistency', 'truncate_sql'),
          ligne(l, 'Copie hors site', jours(l.offsite_every_days) + (l.offsite_every_days ? ', ' + K.t('gardée {d} j', { d: l.offsite_keep_days }) : '') + (l.offsite_immutable ? ', ' + K.t('immuable') : ''), 'offsite_every_days', 'offsite_keep_days', 'offsite_immutable'),
          ['Destination', cn(l.offsite_target_id) ? cn(l.offsite_target_id).name : l.offsite_every_days && !l.offsite_repository_id ? K.pill('aucune', 'warn') : K.t('aucune')],
          ligne(l, 'Copie sur bande', l.tape_library_id ? gfs(l, bn(l.tape_library_id)) : K.t('non'), 'tape_weekly_keep', 'tape_monthly_keep', 'tape_yearly_keep', 'tape_worm'),
          ligne(l, 'RPO / RTO visés', heures(l.rpo_hours) + ' / ' + heures(l.rto_hours), 'rpo_hours', 'rto_hours'),
          ligne(l, 'Journaux SQL', l.sql_logs ? K.t('toutes les {m} min, gardés {d} j', { m: l.sql_log_minutes, d: l.sql_log_retention_days }) : K.t('non'), 'sql_logs', 'sql_log_minutes', 'sql_log_retention_days'),
          ['RPO SQL visé', l.sql_logs ? K.pill(K.t('{m} min', { m: l.sql_log_minutes }), 'info', 'database') : K.t('— (RPO des points)')],
          ligne(l, 'Test de restauration', jours(l.verify_every_days), 'verify_every_days'),
          ligne(l, 'Test du plan PRA', l.plan_test_days ? jours(l.plan_test_days) : K.t('non exigé'), 'plan_test_days'),
          ligne(l, 'Option PCA', l.level === 'platinum' ? K.t('toujours (Platinum = Gold + PCA)') : l.pca ? K.t('proposée cochée') : K.t('possible'), 'pca'),
          ['Dépôt', rn(l.repository_id) || K.t('premier dépôt')], ['Dépôt hors site', rn(l.offsite_repository_id) || K.t('aucun')],
          ['SLA', l.sla_id ? l.label : K.t('créé au premier usage')]])))))); 
      el.append(K.note('PRA : sauvegarde et copie hors site (kstore immuable ou bande), plan orchestré, test planifié en réseau isolé avec RTO mesuré. PCA (option) : réplique sur un 2ᵉ hôte ou site, RPO et RTO d\'environ 15 min ; sans hôte ou site cible, la VM reste en PRA seul.', 'info'));
    }
  };

  /* ================================================================== page « Plans de reprise » */
  async function editPlan(p) {
    const vms = (await K.get('/api/v1/vms')).filter((v) => v.sla_id);
    const name = K.input({ value: p ? p.name : '', maxlength: 63 });
    const desc = h('textarea', { class: 'input', rows: 2, maxlength: 500, 'aria-label': 'Description' }, document.createTextNode(p ? p.description : ''));
    const test = K.input({ type: 'number', min: 0, max: 365, value: p ? p.test_every_days : 0 });
    const c = (p && p.target) || {};
    const host = K.input({ value: c.host || '', maxlength: 80 }), ds = K.input({ value: c.datastore || '', maxlength: 80 }), net = K.input({ value: c.network || '', maxlength: 80 });
    const suf = K.input({ value: c.suffix === undefined ? '-pra' : c.suffix, maxlength: 20 });
    const rows = [];
    const tbody = h('div', { class: 'plan-steps' });
    const nomVm = (u) => (vms.find((v) => v.uuid === u) || {}).name || u;
    const redrawDeps = () => rows.forEach((r) => r.deps());
    const add = (s) => {
      const vm = K.select(vms.map((v) => [v.uuid, v.name]), s ? s.vm_uuid : (vms[0] || {}).uuid, { 'aria-label': 'VM' });
      const ordre = K.input({ type: 'number', min: 1, max: 99, value: s ? s.order : (rows.length ? +rows[rows.length - 1].ordre.value + 1 : 1), 'aria-label': 'Groupe', class: 'input input-num' });
      const delai = K.input({ type: 'number', min: 0, max: 3600, value: s ? s.delay_s : 0, 'aria-label': 'Délai (s)', class: 'input input-num' });
      const deps = h('select', { class: 'input', multiple: true, size: 3, 'aria-label': 'Dépend de' });
      const ip = s && s.ip ? s.ip : {};
      const addr = K.input({ value: ip.address || '', maxlength: 45, 'aria-label': 'Nouvelle adresse' });
      const pre = K.input({ type: 'number', min: 0, max: 128, value: ip.prefix || 24, class: 'input input-num', 'aria-label': 'Préfixe' });
      const gw = K.input({ value: ip.gateway || '', maxlength: 45, 'aria-label': 'Passerelle' });
      const dns = K.input({ value: (ip.dns || []).join(', '), maxlength: 200, 'aria-label': 'DNS' });
      let choisis = new Set(s ? s.depends_on : []);
      const r = { vm, ordre, delai, deps: () => {
        choisis = new Set([...deps.selectedOptions].map((o) => o.value).concat(deps.options.length ? [] : [...choisis]));
        K.clear(deps).append(...rows.filter((x) => x !== r && +x.ordre.value < +ordre.value).map((x) => h('option', { value: x.vm.value, selected: choisis.has(x.vm.value) }, nomVm(x.vm.value))));
      }, get: () => ({ vm_uuid: vm.value, order: +ordre.value, delay_s: +delai.value, depends_on: [...deps.selectedOptions].map((o) => o.value),
        ip: addr.value.trim() ? { address: addr.value.trim(), prefix: +pre.value, gateway: gw.value.trim() || null, dns: K.lines(dns.value) } : null }) };
      const row = h('div', { class: 'plan-step' }, K.field('VM', vm), K.field('Groupe', ordre), K.field('Délai (s)', delai), K.field('Dépend de', deps),
        h('div', { class: 'plan-ip' }, K.field('Nouvelle adresse', addr, 'Facultatif.'), K.field('Préfixe', pre), K.field('Passerelle', gw), K.field('DNS', dns, 'Séparés par des virgules.')),
        K.btn('Retirer', () => { row.remove(); rows.splice(rows.indexOf(r), 1); redrawDeps(); }, 'btn-sm btn-ghost', {}, 'trash-2'));
      [vm, ordre].forEach((x) => x.addEventListener('change', redrawDeps));
      rows.push(r); tbody.append(row); redrawDeps();
    };
    if (p) p.steps.forEach(add); else if (vms.length) add();
    if (!vms.length) { K.toast('Aucune VM protégée à mettre dans un plan.', 'warn'); return; }
    K.modal(p ? K.t('Modifier le plan {n}', { n: p.name }) : 'Nouveau plan de reprise', h('div', { class: 'form' },
      h('div', { class: 'form-grid' }, K.field('Nom', name), K.field('Tester tous les (jours)', test, '0 : selon le niveau des VM (Gold : hebdomadaire).')), K.field('Description', desc),
      h('div', { class: 'label-upper' }, 'Cible de la reprise'),
      h('div', { class: 'form-grid' }, K.field('Hôte', host, 'Vide : hôte d\'origine.'), K.field('Datastore', ds), K.field('Réseau', net), K.field('Suffixe du nom', suf)),
      h('div', { class: 'label-upper' }, 'VM du plan'),
      K.note('Groupe 1 démarre d\'abord, puis le groupe 2… Une VM ne dépend que de VM d\'un groupe précédent ; si une dépendance échoue, elle n\'est pas lancée. La nouvelle adresse est reportée dans le runbook (à appliquer dans la VM reprise).', 'info'),
      tbody, K.btn('Ajouter une VM', () => add(), 'btn-sm', {}, 'plus')), [
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: p ? 'Enregistrer' : 'Créer', kind: 'btn-primary', icon: 'save', action: async () => {
        const body = { name: name.value.trim(), description: desc.value.trim(), test_every_days: +test.value, steps: rows.map((r) => r.get()),
          target: { host: host.value.trim() || null, datastore: ds.value.trim() || null, network: net.value.trim() || null, suffix: suf.value.trim() } };
        if (p) await K.put('/api/v1/reprise/plans/' + enc(p.id), body); else await K.post('/api/v1/reprise/plans', body);
        K.toast(p ? 'Plan enregistré.' : 'Plan créé.', 'ok'); K.refresh();
      } }], { wide: true, icon: 'list-ordered', tone: 'protect' });
  }

  K.pages.plans = {
    title: 'Plans de reprise',
    async render(el) {
      const plans = await K.get('/api/v1/reprise/plans');
      el.append(K.pageHead(null, 'Un plan reprend une application entière : groupes et ordre de démarrage, dépendances, délais, changement d\'adresse. Le test du plan restaure chaque VM en réseau isolé dans l\'ordre et mesure le RTO.',
        [K.can('admin') ? K.btn('Nouveau plan', () => editPlan(null), 'btn-primary', {}, 'plus') : null]));
      el.append(K.tabs(K.REPRISE_TABS, 'plans'));
      const groupes = (p) => new Set(p.steps.map((s) => s.order)).size;
      const testPill = (p) => p.active ? K.pill(K.t(K.KIND_LABEL[p.active.kind] || p.active.kind), 'info', 'activity') : !p.last_test ? K.pill('jamais testé', 'off') : p.last_test_ok ? K.pill('test réussi', 'ok') : K.pill('test en échec', 'danger');
      K.master(el, {
        search: true,
        groups: [{ key: 'p', title: 'Plans', icon: 'list-ordered', items: plans, id: (p) => p.id, cols: 3,
          empty: K.empty('list-ordered', 'Aucun plan de reprise', 'Créer un plan pour une application : ses VM, leur ordre de démarrage et leurs dépendances.', K.can('admin') ? [K.btn('Nouveau plan', () => editPlan(null), 'btn-primary', {}, 'plus')] : null, true),
          row: (p) => ({ icon: 'list-ordered', tone: 'protect', name: p.name, sub: p.description ? document.createTextNode(p.description) : K.plural(p.steps.length, 'VM', 'VM'),
            cols: [['VM', String(p.steps.length)], ['Groupes', String(groupes(p))], ['RTO mesuré', p.last_rto_s !== null && p.last_rto_s !== undefined ? K.span(p.last_rto_s) : '—']],
            end: [testPill(p)] }) }],
        detail(p) {
          const nom = {}; for (const s of p.steps) nom[s.vm_uuid] = s.vm_name;
          const c = p.target || {};
          const rtoOk = p.rto_target_s && p.last_rto_s !== null && p.last_rto_s !== undefined ? p.last_rto_s <= p.rto_target_s : null;
          return { icon: 'list-ordered', tone: 'protect', title: p.name, sub: p.description ? document.createTextNode(p.description) : null, status: [testPill(p)],
            body: h('div', {}, K.summary([['Cible', [c.host, c.datastore, c.network].filter(Boolean).join(' · ') || K.t('emplacement d\'origine')],
              ['Test planifié', p.test_every_days ? jours(p.test_every_days) : K.t('selon le niveau des VM')],
              ['Dernier test', p.last_test ? K.date(p.last_test) : K.t('jamais')],
              ['RTO mesuré', p.last_rto_s !== null && p.last_rto_s !== undefined ? K.pill(K.span(p.last_rto_s), rtoOk === null ? 'info' : rtoOk ? 'ok' : 'danger', 'timer') : '—'],
              ['RTO visé', p.rto_target_s ? K.span(p.rto_target_s) : '—'], ['Dernière reprise', p.last_run ? K.date(p.last_run) : K.t('aucune')]]),
            K.dsection('Ordre de démarrage', 'list-ordered', K.table([
              { label: 'Groupe', render: (s) => String(s.order) }, { label: 'VM', render: (s) => h('span', { class: 'btn-row' }, s.vm_name, s.level ? K.niveauPill(s.level) : null) },
              { label: 'Délai', render: (s) => s.delay_s ? s.delay_s + ' s' : '—' }, { label: 'Dépend de', render: (s) => s.depends_on.map((x) => nom[x] || x).join(', ') || '—' },
              { label: 'Nouvelle adresse', render: (s) => s.ip ? s.ip.address + '/' + s.ip.prefix : '—' }], p.steps, { compact: true })),
            p.last_test_session ? K.btn('Journal du dernier test', () => K.watchSession(p.last_test_session, K.t('Test du plan {n}', { n: p.name }), { icon: 'badge-check' }), 'btn-sm btn-ghost', {}, 'file-text') : null),
            actions: [K.can('operator') ? K.btn('Tester le plan', async () => {
              const r = await K.post('/api/v1/reprise/plans/' + enc(p.id) + '/test');
              K.watchSession(r.session, K.t('Test du plan {n}', { n: p.name }), { icon: 'badge-check', onDone: () => K.refresh() });
            }, 'btn-primary', {}, 'badge-check') : null,
            K.btn('Runbook', () => runbook(p), '', {}, 'printer'),
            K.can('admin') ? K.btn('Modifier', () => editPlan(p), '', {}, 'pencil') : null,
            K.can('admin') ? K.btn('Lancer la reprise…', () => K.confirmDanger('Lancer la reprise', K.t('Les {n} VM du plan {p} seront restaurées et démarrées sur la cible, dans l\'ordre du plan. Vérifier qu\'aucune VM d\'origine encore en service n\'entre en conflit d\'adresse.', { n: p.steps.length, p: p.name }), p.name, async (_, totp) => {
              const r = await K.post('/api/v1/reprise/plans/' + enc(p.id) + '/run', { confirm: p.name, totp: totp || null });
              K.watchSession(r.session, K.t('Reprise : {n}', { n: p.name }), { icon: 'life-buoy', onDone: () => K.refresh() });
            }), 'btn-danger', {}, 'life-buoy') : null,
            K.can('admin') ? K.btn('Supprimer', () => K.confirmDanger('Supprimer le plan', K.t('Le plan {n} sera supprimé (les VM et leurs points ne changent pas).', { n: p.name }), p.name, async () => {
              await K.del('/api/v1/reprise/plans/' + enc(p.id)); K.toast('Plan supprimé.', 'ok'); K.refresh();
            }), 'btn-danger', {}, 'trash-2') : null] };
        },
      });
    }
  };
})();
