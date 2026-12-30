"""Interface des identifiants invités et des journaux SQL Server (0.6.4) : avertissements en gras (compte partagé du
SLA, base dont un autre outil sauvegarde les journaux), exclusivité troncature / journaux kastel dans le SLA et les
niveaux, routes de l'API appelées par l'interface, textes traduits en anglais."""
import json
import os
import re

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(R, 'server', 'kastel', 'static')
PARTAGE = ('Compte partagé par toutes les VM du SLA : un invité compromis peut le lire et le rejouer sur les autres VM. '
           'Préférez un identifiant par VM (Infrastructure › Comptes invités).')
AUTRE_OUTIL = ("Journaux sauvegardés par un autre outil : kastel ne les sauvegarde pas pour cette base (sinon la chaîne "
               "de l'autre outil serait cassée)")
INUTILE = ('Avec « Journaux SQL sauvegardés par kastel », la troncature est inutile : chaque sauvegarde de journal par '
           'kastel vide déjà la partie inactive du journal.')


def _lire(*p):
    return open(os.path.join(STATIC, *p), encoding='utf-8').read()


def _en():
    return json.loads(_lire('i18n', 'en.json'))['exact']


def test_avertissement_compte_partage_en_gras():
    js = _lire('pages', 'slas.js')
    assert "h('strong', {}, K.t('" + PARTAGE + "'))" in js
    assert _en()[PARTAGE].startswith('Account shared by all VMs of the SLA')


def test_avertissement_autre_outil_en_gras():
    js = _lire('pages', 'sql.js')
    assert "const FOREIGN = '" + AUTRE_OUTIL.replace("'", "\\'") + "'" in js
    assert "h('strong', {}, K.t(FOREIGN))" in js
    assert _en()[AUTRE_OUTIL].startswith('Logs backed up by another tool')


def test_troncature_inutile_avec_journaux_kastel():
    for f in ('slas.js', 'reprise.js'):
        assert INUTILE in _lire('pages', f), f
    js = _lire('pages', 'slas.js')
    # la case des journaux kastel désactive la troncature, et l'inverse
    assert '!logs.input.checked' in js and 'logs.input.disabled = trunc.input.checked' in js
    rp = _lire('pages', 'reprise.js')
    assert 'trunc.input.disabled = logs.input.checked' in rp and 'logs.input.disabled = trunc.input.checked' in rp
    assert INUTILE in _en()


def test_restauration_sql_apercu_et_remplacement():
    js = _lire('pages', 'sql.js')
    assert "'/api/v1/sql/restore/plan'" in js and "'/api/v1/sql/restore'" in js
    # bouton Restaurer inactif tant que l'aperçu n'est pas fait ; aperçu refait si les réglages changent
    assert 'btnOk.disabled = true' in js and 'JSON.stringify(o) !== JSON.stringify(plan)' in js
    # remplacement : nom exact recopié et ré-authentification
    assert 'confirm.value !== o.database' in js and 'o.totp' in js
    # heure du navigateur envoyée en époque UTC (secondes)
    assert 'Math.floor(new Date(at.value).getTime() / 1000)' in js


def test_mot_de_passe_en_ecriture_seule():
    js = _lire('pages', 'invites.js')
    assert "type: 'password'" in js and 'laisser vide pour ne pas changer' in js
    assert 'if (pw.value) body.password = pw.value;' in js
    assert 'K.confirmName(' in js


def test_routes_appelees_existent():
    from kastel import app as appmod
    # schéma OpenAPI (interface publique) : `app.routes` ne liste plus les routes des routeurs inclus depuis
    # FastAPI 0.1xx récent (routeurs inclus paresseusement, objets `_IncludedRouter` sans `path`)
    chemins = set(appmod.app.openapi()['paths'])
    attendus = ['/api/v1/guest-credentials', '/api/v1/guest-credentials/{cid}', '/api/v1/guest-credentials/{cid}/test',
                '/api/v1/vms/{vm_uuid}/guest-credentials', '/api/v1/sql/vms', '/api/v1/sql/vms/{vm_uuid}',
                '/api/v1/sql/vms/{vm_uuid}/run', '/api/v1/sql/restore/plan', '/api/v1/sql/restore']
    for c in attendus:
        assert c in chemins, c


def test_pages_chargees_et_menu():
    idx = _lire('index.html')
    assert '/static/pages/invites.js' in idx and '/static/pages/sql.js' in idx
    app = _lire('app.js')
    assert re.search(r"key: 'comptes-invites'.*group: 'Infrastructure'.*operator: true", app)
    assert "['comptes-invites', 'Comptes invités']" in app and "['sql', 'Journaux SQL']" in app
