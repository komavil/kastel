"""Interface de la protection Active Directory (pages/ad.js) : page chargée et rangée dans Protection › Reprise, routes
de l'API appelées par l'interface, onglets ARIA gardés dans l'adresse, mot de passe du compte du journal en écriture
seule, Restaurer inactif avant l'aperçu, confirmations par nom recopié, avertissements en gras, textes traduits en
anglais."""
import json
import os
import re

R = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(R, 'server', 'kastel', 'static')
DROITS = ('Replicating Directory Changes seul. Jamais « Replicating Directory Changes All » ni « Replicating Directory '
          'Changes In Filtered Set » (LAPS, BitLocker). DirSync ignore les ACL : les attributs confidentiels du schéma et '
          'les secrets connus ne sont jamais gardés par kastel.')
ISOLE = ("Les DC repris restent sur le réseau isolé : leur raccordement à la production est un geste de "
         "l'administrateur, après validation.")


def _lire(*p):
    return open(os.path.join(STATIC, *p), encoding='utf-8').read()


def _js():
    return _lire('pages', 'ad.js')


def _en():
    return json.loads(_lire('i18n', 'en.json'))['exact']


def test_page_chargee_et_menu():
    idx = _lire('index.html')
    # après sql.js (K.localDate, K.tz) et invites.js (K.confirmName)
    assert idx.index('/static/pages/sql.js') < idx.index('/static/pages/ad.js')
    app = _lire('app.js')
    assert re.search(r"key: 'ad', label: 'Active Directory',.*group: 'Protection'.*parent: 'reprise'", app)
    assert "['sql', 'Journaux SQL'], ['ad', 'Active Directory']" in app
    assert 'K.pages.ad = {' in _js() and "K.tabs(K.REPRISE_TABS, 'ad')" in _js()


def test_usage_ad_des_identifiants_invites():
    """Usages « ad » (lecture seule) et « ad-reprise » (copies de DC restaurées) : mêmes clés que le serveur, tous
    les usages du serveur proposés par l'interface, libellés traduits."""
    import re
    js = _lire('pages', 'invites.js')
    assert "['ad', 'Contrôleur de domaine', 'lecture seule : inventaire et contrôles AD" in js
    assert "['ad-reprise', 'Reprise de forêt (DC restaurés)', 'étapes du test de reprise de forêt" in js
    from kastel import comptes_invites
    bloc = js[js.index('K.USAGES = ['):]
    bloc = bloc[:bloc.index(']];') + 3]
    assert set(re.findall(r"\['([a-z-]+)', '", bloc)) == set(comptes_invites.USAGES)
    en = _en()
    for t in ('Reprise de forêt (DC restaurés)', 'Contrôleur de domaine'):
        assert t in en, t


def test_journal_pagination_integrite_delta_point_propre():
    js = _js()
    # alertes sensibles paginées (limit ≤ 1000, offset)
    assert "'/sensitive?limit=' + PAGE_SENS + '&offset=' + sens.length" in js and 'PAGE_SENS = 200' in js
    # intégrité : dernière empreinte, lignes non scellées, heure du contrôle
    assert 'integ.last_hash' in js and 'integ.unsealed' in js and 'integ.checked' in js
    # gros groupes : delta (old = retirés, new = ajoutés)
    assert "x.delta ? h('span', {}, h('span', { class: 'muted' }, K.t('retirés')" in js and "K.t('ajoutés')" in js
    assert js.count('avant(x, 2)') == 2 and js.count('apres(x, 2)') == 2
    # point propre : total et premier changement de niveau erreur
    assert 'r.total ?? r.sensitive.length' in js and 'r.first_error' in js
    from kastel import annuaire_api
    paths = {r.path: r for r in annuaire_api.router.routes}
    q = {p.name for p in paths['/api/v1/ad/forests/{fid}/sensitive'].dependant.query_params}
    assert {'limit', 'offset'} <= q, q


def test_routes_appelees_existent():
    from kastel import app as appmod
    chemins = set(appmod.app.openapi()['paths'])
    js = _js()
    attendus = ['/api/v1/ad/dcs', '/api/v1/ad/dcs/{vm_uuid}', '/api/v1/ad/dcs/{vm_uuid}/inventory', '/api/v1/ad/dcs/{vm_uuid}/points',
                '/api/v1/ad/restore-checks', '/api/v1/ad/forests', '/api/v1/ad/forests/{fid}',
                '/api/v1/ad/forests/{fid}/test', '/api/v1/ad/forests/{fid}/sync', '/api/v1/ad/forests/{fid}/marks',
                '/api/v1/ad/forests/{fid}/integrity', '/api/v1/ad/forests/{fid}/changes',
                '/api/v1/ad/forests/{fid}/sensitive', '/api/v1/ad/forests/{fid}/sensitive/{sid}/who',
                '/api/v1/ad/forests/{fid}/objects', '/api/v1/ad/forests/{fid}/objects/{guid}',
                '/api/v1/ad/forests/{fid}/compare', '/api/v1/ad/forests/{fid}/clean-point',
                '/api/v1/ad/forests/{fid}/restore/plan', '/api/v1/ad/forests/{fid}/restore',
                '/api/v1/ad/forests/{fid}/authoritative', '/api/v1/ad/forests/{fid}/recovery',
                '/api/v1/ad/forests/{fid}/recovery/test', '/api/v1/ad/forests/{fid}/recovery/run']
    for c in attendus:
        assert c in chemins, c
    for c in ("'/dcs/' + enc(d.vm_uuid) + '/inventory'", "'/dcs/' + enc(d.vm_uuid) + '/points'", "'/restore-checks'",
              "'/marks'", "'/integrity'", "'/changes?limit=200'", "'/sensitive?limit=' + PAGE_SENS", "'/sensitive/' + enc(s.id) + '/who'",
              "'/objects?limit=100&q='", "'/objects/' + enc(o.guid) + '?at='", "'/compare?t1='", "'/clean-point?start='",
              "'/restore/plan'", "'/restore'", "'/authoritative?dn='", "'/recovery'", "'/recovery/test'", "'/recovery/run'",
              "'/test'", "'/sync'"):
        assert c in js, c


def test_onglets_aria_gardes_dans_l_adresse():
    js = _js()
    assert "role: 'tablist'" in js and "role: 'tab'" in js and "role: 'tabpanel'" in js
    assert "'aria-selected'" in js and "'aria-controls'" in js and "'aria-labelledby'" in js
    assert "ArrowRight" in js and "ArrowLeft" in js and "Home: 0" in js and "End: n - 1" in js
    assert "K.setQuery({ onglet:" in js and "q.get('onglet')" in js and "q.get('foret')" in js
    for k in ('dcs', 'journal', 'restauration', 'point-propre', 'foret'):
        assert f"['{k}', " in js, k


def test_mot_de_passe_du_journal_en_ecriture_seule():
    js = _js()
    assert "K.input({ type: 'password', maxlength: 500, autocomplete: 'new-password', placeholder: f ? K.t('laisser vide pour ne pas changer') : '' })" in js
    assert 'if (pw.value) b.password = pw.value;' in js
    assert "f.password_set ?" in js
    # le formulaire ne relit jamais un mot de passe (le serveur n'en renvoie pas)
    assert 'config.password' not in js and 'f.password ' not in js
    from kastel import annuaire_journal
    assert 'password' not in annuaire_journal.DEFAUT


def test_restaurer_inactif_avant_apercu():
    js = _js()
    assert "K.btn('Restaurer…'" in js
    assert "{ disabled: true, title: K.can('admin')" in js and 'btnOk.disabled = true;' in js
    # actif seulement après un aperçu qui a des opérations et une empreinte ; refait si les réglages changent
    assert 'plan = p.ops && p.ops.length && p.digest ? p : null;' in js
    assert 'btnOk.disabled = !plan || !K.can(\'admin\');' in js
    assert "function invalide() { plan = null; sig = null; K.clear(apercu); btnOk.disabled = true; }" in js
    assert "sig !== JSON.stringify(corps())" in js
    assert "at.addEventListener('change'" in js and 'onchange: invalide' in js
    # écriture : compte saisi, mot de passe jamais gardé, ré-authentification, empreinte de l'aperçu
    assert "digest: plan.digest, user: user.value.trim(), password: pw.value, totp:" in js
    assert "pw.value = '';" in js
    # heure du navigateur envoyée en époque UTC (secondes)
    assert 'Math.floor(new Date(v).getTime() / 1000)' in js


def test_attributs_a_effet_de_securite_sur_demande():
    js = _js()
    from kastel import annuaire_journal
    import re
    # même liste que le moteur : aucun attribut « sur demande » oublié ni inventé par l'interface
    bloc = js[js.index('const SECU = ['):js.index('const DROITS')]
    assert set(re.findall(r"\['([a-z-]+)', '", bloc)) == annuaire_journal.SUR_DEMANDE
    # non cochés par défaut, avertissement en gras
    assert "SECU.map(([k, l, hint]) => ({ k, ...K.check(l, false, { value: k }, hint) }))" in js
    assert "h('strong', {}, K.t('Ces attributs changent directement les droits, la délégation" in js


def test_confirmations_par_nom_recopie():
    js = _js()
    # suppression d'une forêt : nom recopié + ré-authentification (K.confirmDanger), corps envoyé avec DELETE
    assert "K.confirmDanger('Supprimer la forêt du journal'" in js and 'f.name, async (confirm, totp)' in js
    assert "K.api('DELETE', API + '/forests/' + enc(f.id), { confirm, totp: totp || null })" in js
    # reprise réelle : nom de la forêt recopié, réseau isolé, TOTP
    assert 'if (conf.value !== f.name)' in js
    assert "const b = { confirm: conf.value, network: net.value.trim(), user: user.value.trim(), password: pw.value, totp:" in js
    # retrait d'un DC de la liste : nom du DC recopié + ré-authentification, corps envoyé avec DELETE
    assert "K.api('DELETE', API + '/dcs/' + enc(d.vm_uuid), { confirm, totp: totp || null })" in js and 'nom, async (confirm, totp)' in js


def test_avertissements_en_gras():
    js = _js()
    assert "const DROITS = '" + DROITS.replace("'", "\\'") + "'" in js
    assert "K.note(h('strong', {}, K.t(DROITS)), 'warn')" in js
    assert "const ISOLE = '" + ISOLE.replace("'", "\\'") + "'" in js
    assert "h('strong', {}, K.t(ISOLE))" in js
    en = _en()
    assert en[DROITS].startswith('Replicating Directory Changes only. Never')
    assert en[ISOLE].startswith('Recovered DCs stay on the isolated network')


def test_procedure_autoritaire_commandes_copiables():
    js = _js()
    assert 'K.adProcedure = (steps)' in js and "s.command ? commande(s.command) : null" in js
    assert 'navigator.clipboard.writeText(txt)' in js
    from kastel import annuaire_journal
    steps = annuaire_journal.procedure_autoritaire('CN=Paie,OU=Groupes,DC=exemple,DC=lan', False, 'exemple.lan')
    en = _en()
    for s in steps:
        assert s['title'] in en, s['title']
        assert s['text'] in en, s['text']


def test_textes_traduits():
    """Chaque littéral français de ad.js est traduit (entrée exacte), comme le vérifie tools/i18n-check.py."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('i18n_check', os.path.join(R, 'tools', 'i18n-check.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    en = _en()
    manquants = []
    for t in m.litteraux(_js()):
        if not re.search(r'[A-Za-zÀ-ÿ]{3}', t) or m.CODE.fullmatch(t) or t in m.IGNORE:
            continue
        if not re.search(r'[À-ÿ]', t) and not (set(re.findall(r"[a-zà-ÿ']+", t.lower())) & m.MOTS_FR):
            continue
        if t.strip() not in en:          # K.t traduit le texte rogné
            manquants.append(t)
    assert not manquants, manquants[:20]
    # étapes de la reprise de forêt et contrôles d'un DC, affichés tels que le serveur les renvoie
    from kastel import annuaire_foret
    for lib in annuaire_foret.LIBELLES.values():
        assert lib in en, lib


def test_reauthentification_et_tls_toujours_verifie():
    """Déclarer / modifier une forêt et régler la reprise exigent la ré-authentification (totp) ; plus de case pour
    désactiver la vérification TLS (refusée par le serveur) ; mot de passe à ressaisir si la connexion change."""
    js = _js()
    debut = js.index('function editForet')
    fin = js.index('function supprimerForet')
    edit = js[debut:fin]
    assert 'K.reauthField()' in edit and 'totp: reauthOk() ? totpVal(ra) : null' in edit
    assert 'verify_tls: true' in edit and 'Vérifier le certificat du serveur' not in js
    assert 'if (sensible && !pw.value)' in edit and 'RESSAISIR' in edit
    rec = js[js.index("K.card('Réglages de la reprise'"):]
    assert "K.put(base + '/recovery'" in rec and 'totp })' in rec.split("K.card('Essais passés'")[0]
    # un lecteur ne reçoit ni dn, ni detail, ni who, ni bind_user : l'interface ne doit pas casser
    assert 's.detail ? ' in js and "c.bind_user ? h('code'" in js
    en = _en()
    for t in ('Serveurs, chiffrement, autorité ou compte modifiés : ressaisir le mot de passe du compte du journal.',
              'Le certificat du serveur est toujours vérifié (nom et autorité).', 'détail : opérateur seulement'):
        assert t in en, t


def test_reprise_reelle_compte_entreprise_jamais_garde():
    """La reprise réelle envoie le compte d'administration de l'entreprise et son mot de passe (RecoveryRunIn), vidé
    de la page avant l'envoi."""
    js = _js()
    bloc = js[js.index('function repriseReelle'):js.index('function essaiDetail')]
    assert "user: user.value.trim(), password: pw.value" in bloc and "pw.value = '';" in bloc
    assert "type: 'password'" in bloc and 'K.reauthField()' in bloc
    from kastel import annuaire_api
    champs = set(annuaire_api.RecoveryRunIn.model_fields)
    assert {'confirm', 'network', 'user', 'password', 'totp'} <= champs

