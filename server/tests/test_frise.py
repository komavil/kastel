# SPDX-License-Identifier: AGPL-3.0-or-later
"""Frise des sauvegardes passées (onglet kastel de la VM et vue globale par dossier du plugin) : bornes des jours
dans le fuseau du navigateur, état de chaque jour (ok, warn, ko, idle, none), agrégation par dossier, lecture en base."""
import pytest

from kastel import frise

H = 3600
J = 86400
NOW = 1_767_225_600 + 15 * H          # 2026-01-01 15:00 UTC


def test_valider():
    assert frise.valider(None, None) == (30, 0)
    assert frise.valider(7, -60) == (7, -60)
    for j, d in ((0, 0), (91, 0), (30, 841), (30, -841), ('30', 0)):
        with pytest.raises(frise.FriseError):
            frise.valider(j, d)


def test_bornes_jours_fuseau():
    b = frise.bornes_jours(NOW, 3, 0)
    assert len(b) == 3 and b[-1] == (NOW - 15 * H, NOW)            # aujourd'hui s'arrête à maintenant
    assert b[0][0] == NOW - 15 * H - 2 * J and b[0][1] - b[0][0] == J
    # Paris en hiver : getTimezoneOffset() = -60 → le jour local commence à 23:00 UTC la veille
    b = frise.bornes_jours(NOW, 1, -60)
    assert b[0][0] == NOW - 16 * H


def test_etats_des_jours():
    # sauvegarde toutes les 6 h (RPO 6 h) ; protégée depuis 4 jours ; hier : une sauvegarde en échec
    debut = NOW - 15 * H - 3 * J
    pts = [{'created': t, 'verified': 'vérifié' if t == debut else 'non vérifié'}
           for t in range(debut, NOW - 15 * H - J, 6 * H)]                       # jours -3 et -2 couverts
    pts += [{'created': NOW - 15 * H - J + 2 * H, 'verified': 'non vérifié'}]   # hier, un seul point
    sess = [{'created': NOW - 15 * H - J + 8 * H, 'ended': NOW - 15 * H - J + 8 * H + 60, 'state': 'échec'}]
    f = frise.frise_vm(pts, sess, 6, NOW, jours=5)
    etats = [c['state'] for c in f['days']]
    assert etats[0] == 'none'                       # avant la protection
    assert etats[1] == 'ok' and f['days'][1]['verified'] == 1
    assert etats[2] == 'ok'
    assert etats[3] == 'ko'                         # RPO dépassé à la fin de la journée d'hier
    assert etats[4] == 'ko'                         # aujourd'hui : dernier point il y a plus de 6 h
    assert f['days'][3]['failed'] == 1 and f['days'][3]['points'] == 1
    assert f['counts']['ko'] == 2 and sum(f['counts'].values()) == 5


def test_warn_et_idle():
    # RPO 7 jours : un jour sans point mais dans le RPO = idle ; un point + un échec le même jour = warn
    pts = [{'created': NOW - 15 * H - 2 * J + H, 'verified': 'non vérifié'},
           {'created': NOW - 2 * H, 'verified': 'non vérifié'}]
    sess = [{'created': NOW - 3 * H, 'ended': NOW - 3 * H + 30, 'state': 'échec'}]
    f = frise.frise_vm(pts, sess, 7 * 24, NOW, jours=3)
    assert [c['state'] for c in f['days']] == ['ok', 'idle', 'warn']


def test_sans_niveau_tout_none():
    f = frise.frise_vm([{'created': NOW - H, 'verified': 'non vérifié'}], [], None, NOW, jours=2)
    assert [c['state'] for c in f['days']] == ['none', 'none'] and f['days'][1]['points'] == 1


def test_seulement_des_echecs():
    f = frise.frise_vm([{'created': NOW - 15 * H - J + H, 'verified': None}],
                       [{'created': NOW - H, 'ended': NOW - H + 5, 'state': 'échec'}], 48, NOW, jours=2)
    assert [c['state'] for c in f['days']] == ['ok', 'ko']


def test_frise_groupe():
    a = frise.frise_vm([{'created': NOW - H, 'verified': None}], [], 24, NOW, jours=2)
    b = frise.frise_vm([], [{'created': NOW - 2 * J, 'ended': NOW - 2 * J, 'state': 'échec'}], 24, NOW, jours=2)
    g = frise.frise_groupe([a, b])
    assert g['vms'] == 2 and len(g['days']) == 2
    assert g['days'][1]['ok'] == 1 and g['days'][1]['ko'] == 1 and g['days'][1]['state'] == 'ko'
    assert set(g['days'][0]) >= {'ok', 'warn', 'ko', 'idle', 'none', 'points', 'failed', 'start', 'end'}
    assert frise.frise_groupe([]) == {'days': [], 'vms': 0}


def test_charger_vm(fresh_db):
    from kastel import reprise as rp
    db = fresh_db
    db.x("INSERT INTO repository(id, name, kind, server, export, created) VALUES('r1', 'depot', 'nfs', '192.0.2.40', "
         "'/srv/depot', 1)")
    db.x("INSERT INTO vcenter(id, host, username, thumbprint, created) VALUES('v1', '192.0.2.10', 'svc', 'AA', 1)")
    sid = rp.assurer_sla('silver', 'test')
    db.x("INSERT INTO vm(uuid, vcenter_id, moid, name, sla_id, seen) VALUES('u1', 'v1', 'vm-1', 'web-01', ?, 1)", (sid,))
    # un point très ancien (début de la protection), puis un point il y a 2 h
    for pid, t in (('p0', NOW - 60 * J), ('p1', NOW - 2 * H)):
        db.x('INSERT INTO point(id, vm_uuid, vm_name, repository_id, created, kind, consistency, manifest) '
             "VALUES(?, 'u1', 'web-01', 'r1', ?, 'incrémental', 'applicative', '{}')", (pid, t))
    f = frise.charger_vm('u1', NOW, 30, 0)
    assert f['level'] == 'silver' and f['rpo_hours'] == 6 and len(f['days']) == 30
    assert f['days'][0]['state'] == 'ko'            # protégée mais sans point depuis 2 mois
    assert f['days'][-1]['state'] == 'ok'
    with pytest.raises(frise.FriseError):
        frise.charger_vm('inconnue', NOW)
