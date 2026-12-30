/* kastel — page « Infrastructure de sauvegarde » (onglet de Vue d'ensemble › Architecture) : schéma généré depuis la configuration réelle de
   kastel (GET /api/v1/infrastructure, server/kastel/infra_sauvegarde.py), le même que dans l'onglet Situation du
   plugin du vSphere Client. Rendu par le composant commun infra-view.js (légende des états, détail au clic ou au
   clavier), dans la langue et le thème de l'interface ; actualisé toutes les 30 s. Sous le schéma : les bandothèques
   (pages/bandes.js, K.tapeInfraCard), avec le nom iSCSI de l'appliance et l'accès à leur gestion. */
'use strict';
(function () {
  const { h } = K;

  K.pages.infrastructure = {
    title: 'Infrastructure de sauvegarde',
    async render(el) {
      const d = await K.get('/api/v1/infrastructure?lang=' + (K.lang === 'en' ? 'en' : 'fr'));
      const n = { ok: 0, warn: 0, ko: 0, off: 0 };
      for (const x of d.nodes || []) if (x.state in n) n[x.state] += 1;
      const st = d.states || {};
      el.append(K.pageHead(null, 'D\'où viennent les sauvegardes, où elles sont gardées et où elles sont copiées, tiré de la configuration réelle de kastel. Chaque élément porte son état ; choisissez-en un pour afficher son détail.', null,
        { stats: [['', String(n.ok), st.ok], ['', String(n.warn), st.warn], ['', String(n.ko), st.ko], ['', String(n.off), st.off]] }));
      el.append(K.tabs(K.ARCHI_TABS, 'infrastructure'));
      const box = h('div', { id: 'infra-sauvegarde' });
      el.append(h('section', { class: 'card' }, h('div', { class: 'card-body' }, box)));
      window.InfraView.render(box, d, K.lang === 'en' ? 'en' : 'fr', kyTheme.actuel() === 'clair' ? 'light' : 'dark');
      // bandothèques (copie sur bandes LTO) : une boîte par bandothèque dans le schéma, la liste et la gestion ici
      if (K.can('operator') && K.tapeInfraCard) el.append(K.tapeInfraCard());
      K.autoRefresh(30000);
    }
  };
})();
