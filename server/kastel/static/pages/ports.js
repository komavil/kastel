/* kastel — page « Ports » (Administration) : un schéma par façon de déployer (le schéma porte les ports), tableau
   Source → Destination | Port | Protocole et bouton Copier. Rendu par le composant commun ports-view.js à partir de
   GET /api/v1/ports (static/ports/ports-data.json, généré par tools/docs/schema-ports.py depuis
   tools/docs/ports_data.py), dans la langue et le thème de l'interface. */
'use strict';
(function () {
  const { h } = K;

  K.pages.ports = {
    title: 'Ports',
    async render(el) {
      const d = await K.get('/api/v1/ports');
      el.append(K.pageHead(null, 'Tous les flux réseau de kastel, relevés sur le code et sur une appliance en service : à ouvrir dans les pare-feu entre l\'appliance, vCenter, les hôtes ESXi, le dépôt et les services d\'infrastructure. Flèche des schémas : du client vers le serveur.'));
      const box = h('div', { class: 'ports-v2' });
      el.append(K.card('Ports', box, null, 'network'));
      window.PortsView.render(box, d, K.lang === 'en' ? 'en' : 'fr', kyTheme.actuel() === 'clair' ? 'light' : 'dark');
    }
  };
})();
