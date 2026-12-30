// SPDX-License-Identifier: AGPL-3.0-or-later
/* Thème choisi avec kastel 0.6 ou avant (« light », « dark ») : mêmes choix, noms de l'interface commune. Lu avant prefs.js. */
(function () {
  'use strict';
  try {
    var v = { light: 'clair', dark: 'sombre' }[localStorage.getItem('kastel.theme')];
    if (v) localStorage.setItem('kastel.theme', v);
  } catch (e) { /* stockage indisponible : thème du système */ }
})();
