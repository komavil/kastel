"""Troncature des journaux SQL Server : avertissement en gras sous la case du SLA, repris dans la confirmation au
cochage, traduit en anglais, et encadré dans la documentation FR / EN."""
import json
import os

import pytest

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FR = ("À n'activer que si kastel est le seul à sauvegarder SQL Server sur cette VM : la troncature casse la chaîne "
      "des sauvegardes de journaux de tout autre outil (plan de maintenance, Veeam…) et la restauration à une heure "
      "précise n'est possible qu'aux points kastel.")


def _lire(*p):
    return open(os.path.join(R, *p), encoding='utf-8').read()


def test_avertissement_interface():
    js = _lire('server', 'kastel', 'static', 'pages', 'slas.js')
    assert FR in js and "h('strong'" in js
    assert 'Par défaut : désactivée (VSS copie, pas de troncature).' in js
    # repris dans la fenêtre de confirmation affichée au cochage
    assert "K.modal('Tronquer les journaux SQL Server', truncWarn()" in js
    en = json.loads(_lire('server', 'kastel', 'static', 'i18n', 'en.json'))['exact']
    assert en[FR].startswith('Only enable this if kastel is the only tool backing up SQL Server')


@pytest.mark.skipif(not os.path.exists(os.path.join(R, '.publication-ignore')), reason='documentation interne absente de la copie publique')
def test_avertissement_documentation():
    fr = _lire('docs', 'coherence-applicative.md')
    assert '> ⚠️ **Troncature des journaux SQL Server — ' + FR + '**' in fr
    en = _lire('docs', 'coherence-applicative.en.md')
    assert '> ⚠️ **SQL Server log truncation — Only enable this if kastel is the only tool backing up SQL Server' in en
    assert 'point-in-time restore is only possible at kastel points.**' in en
