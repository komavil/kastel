# SPDX-License-Identifier: AGPL-3.0-or-later
"""Changement d'adresse à la reprise (reip.py) : règles par réseau, traduction (partie hôte conservée, adresse du
plan prioritaire), script Linux exécuté sur une arborescence de test (netplan, ifupdown, ifcfg, resolv.conf) puis
retour arrière à l'identique, script Windows (JSON incrusté validé), personnalisation refusée pour Windows. Aucune VM :
les scripts invités ne sont jamais lancés sur un vrai système."""
import json
import os
import shutil
import subprocess

import pytest

from kastel import reip

REGLES = [{'name': 'web', 'source': '10.1.20.0/24', 'target': '10.2.20.0/24', 'gateway': '10.2.20.254',
           'dns': ['10.2.0.10', '10.2.0.11']},
          {'name': 'sql', 'source': '10.1.30.0/24', 'target': '10.2.30.0/24', 'network': 'pra-sql'}]


def test_validation_des_regles():
    v = reip.valider_regles(REGLES)
    assert v[0] == {'name': 'web', 'source': '10.1.20.0/24', 'target': '10.2.20.0/24', 'gateway': '10.2.20.254',
                    'dns': ['10.2.0.10', '10.2.0.11'], 'network': None}
    for bad, msg in (({'source': '10.1.20.0/24', 'target': '10.2.0.0/16'}, 'même taille'),
                     ({'source': '10.1.20.5/24', 'target': '10.2.20.0/24'}, 'CIDR'),
                     ({'source': '10.1.20.0/24', 'target': '10.1.20.0/24'}, 'identique'),
                     ({'source': '10.1.20.0/24', 'target': '10.2.20.0/24', 'gateway': '10.3.0.1'}, 'hors'),
                     ({'source': '10.1.20.0/24', 'target': '10.2.20.0/24', 'dns': ['x']}, 'DNS'),
                     ({'source': 'fd00::/64', 'target': 'fd01::/64'}, 'IPv4')):
        with pytest.raises(reip.ReipError, match=msg):
            reip.valider_regles([{'name': 'r', **bad}])
    with pytest.raises(reip.ReipError, match='chevauchent'):
        reip.valider_regles([{'name': 'a', 'source': '10.1.0.0/16', 'target': '10.2.0.0/16'},
                             {'name': 'b', 'source': '10.1.20.0/24', 'target': '10.3.20.0/24'}])
    with pytest.raises(reip.ReipError, match='nom'):
        reip.valider_regles([{'name': "a';rm", 'source': '10.1.0.0/16', 'target': '10.2.0.0/16'}])


def test_traduction_partie_hote_reseau_et_adresse_du_plan():
    lst = reip.valider_regles(REGLES)
    adr = [{'mac': '00:50:56:AA:BB:01', 'ip': '10.1.20.15', 'prefix': 24},
           {'mac': '00:50:56:aa:bb:02', 'ip': '10.1.30.7', 'prefix': 24},
           {'mac': '00:50:56:aa:bb:03', 'ip': '192.0.2.9', 'prefix': 24},
           {'mac': '00:50:56:aa:bb:04', 'ip': '169.254.3.3', 'prefix': 16}]
    ch = reip.traduire(adr, lst, reseau='pra-web')
    assert [(c['mac'], c['old']['ip'], c['new']['ip'], c['rule']) for c in ch] == [
        ('00:50:56:aa:bb:01', '10.1.20.15', '10.2.20.15', 'web')]          # sql restreinte au réseau pra-sql
    assert ch[0]['new']['gateway'] == '10.2.20.254' and ch[0]['new']['dns'] == ['10.2.0.10', '10.2.0.11']
    ch = reip.traduire(adr, lst, reseau='pra-sql')
    assert [c['new']['ip'] for c in ch] == ['10.2.20.15', '10.2.30.7']
    fixe = {'address': '10.16.5.5', 'prefix': 16, 'gateway': '10.16.0.254', 'dns': ['10.16.0.1']}
    ch = reip.traduire(adr, lst, reseau='pra-sql', fixe=fixe)
    assert (ch[0]['new']['ip'], ch[0]['new']['prefix'], ch[0]['rule']) == ('10.16.5.5', 16, 'adresse du plan')
    assert ch[1]['new']['ip'] == '10.2.30.7'


def _racine(tmp_path):
    r = tmp_path / 'invite'
    (r / 'etc/netplan').mkdir(parents=True)
    (r / 'etc/network').mkdir(parents=True)
    (r / 'etc/sysconfig/network-scripts').mkdir(parents=True)
    (r / 'var/lib').mkdir(parents=True)
    (r / 'etc/netplan/50-cloud.yaml').write_text(
        'network:\n  ethernets:\n    ens160:\n      addresses: [10.1.20.15/24]\n      routes:\n'
        '        - to: default\n          via: 10.1.20.254\n      nameservers:\n        addresses: [10.1.0.10]\n')
    (r / 'etc/network/interfaces').write_text('iface ens192 inet static\n  address 10.1.20.150\n'
                                              '  gateway 10.1.20.254\n')
    (r / 'etc/sysconfig/network-scripts/ifcfg-ens160').write_text('IPADDR=10.1.20.15\nPREFIX=24\n'
                                                                    'GATEWAY=10.1.20.254\nDNS1=10.1.0.10\n')
    (r / 'etc/resolv.conf').write_text('nameserver 10.1.0.10\nsearch example.test\n')
    return r


def _lancer(script, racine, tmp_path, passerelle='10.1.20.254'):
    f = tmp_path / 's.sh'
    f.write_text(script)
    p = subprocess.run(['/bin/sh', str(f)], capture_output=True, text=True, timeout=60,
                       env={'PATH': '/usr/bin:/bin', 'KASTEL_REIP_RACINE': str(racine),
                            'KASTEL_REIP_PASSERELLE': passerelle})
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


@pytest.mark.skipif(not shutil.which('sed') or not os.path.exists('/bin/sh'), reason='sh et sed requis')
def test_script_linux_applique_puis_retour_a_l_identique(tmp_path):
    r = _racine(tmp_path)
    avant = {p: p.read_bytes() for p in r.rglob('*') if p.is_file()}
    ch = reip.traduire([{'mac': '00:50:56:aa:bb:01', 'ip': '10.1.20.15', 'prefix': 24}],
                       reip.valider_regles(REGLES))
    stamp = reip.etape()
    res = _lancer(reip.script_linux(ch, stamp), r, tmp_path)
    assert res['stamp'] == stamp and res['files_changed'] == 4 and res['tool'] == 'aucun'
    np = (r / 'etc/netplan/50-cloud.yaml').read_text()
    assert '10.2.20.15/24' in np and 'via: 10.2.20.254' in np and '[10.2.0.10]' in np
    assert '10.1.' not in np
    # adresse voisine (10.1.20.150) jamais touchée par le remplacement de 10.1.20.15 ; passerelle changée
    assert (r / 'etc/network/interfaces').read_text() == ('iface ens192 inet static\n  address 10.1.20.150\n'
                                                          '  gateway 10.2.20.254\n')
    assert (r / 'etc/sysconfig/network-scripts/ifcfg-ens160').read_text() == \
        'IPADDR=10.2.20.15\nPREFIX=24\nGATEWAY=10.2.20.254\nDNS1=10.2.0.10\n'
    assert (r / 'etc/resolv.conf').read_text() == 'nameserver 10.2.0.10\nsearch example.test\n'
    res = _lancer(reip.script_linux_retour(stamp), r, tmp_path)
    assert res['files_restored'] == 4
    for p, b in avant.items():
        assert p.read_bytes() == b, p


@pytest.mark.skipif(not shutil.which('sed'), reason='sed requis')
def test_script_linux_changement_de_prefixe_et_retour_sans_enregistrement(tmp_path):
    r = _racine(tmp_path)
    fixe = {'address': '10.16.5.5', 'prefix': 16, 'gateway': None, 'dns': []}
    ch = reip.traduire([{'mac': '00:50:56:aa:bb:01', 'ip': '10.1.20.15', 'prefix': 24}], [], fixe=fixe)
    _lancer(reip.script_linux(ch, reip.etape()), r, tmp_path)
    assert '10.16.5.5/16' in (r / 'etc/netplan/50-cloud.yaml').read_text()
    f = tmp_path / 'r.sh'
    f.write_text(reip.script_linux_retour('20261228T101010-abcdef'))
    p = subprocess.run(['/bin/sh', str(f)], capture_output=True, text=True,
                       env={'PATH': '/usr/bin:/bin', 'KASTEL_REIP_RACINE': str(r)})
    assert p.returncode == 3 and 'enregistrement absent' in p.stdout


def test_scripts_refusent_les_valeurs_hors_format():
    with pytest.raises(reip.ReipError):
        reip.script_linux([], '../../etc')
    with pytest.raises(reip.ReipError):
        reip.script_windows_retour('x;y')
    bad = [{'mac': "00:50:56:aa:bb:01'@", 'old': {'ip': '10.1.20.15', 'prefix': 24},
            'new': {'ip': '10.2.20.15', 'prefix': 24, 'gateway': None, 'dns': []}}]
    with pytest.raises(reip.ReipError, match='MAC'):
        reip.script_windows(bad, reip.etape())
    bad[0]['mac'] = '00:50:56:aa:bb:01'
    bad[0]['new']['ip'] = "10.2.20.15'@"
    with pytest.raises(ValueError):
        reip.script_windows(bad, reip.etape())


def test_script_windows_contient_les_changements_et_l_enregistrement():
    ch = reip.traduire([{'mac': '00:50:56:aa:bb:01', 'ip': '10.1.20.15', 'prefix': 24}],
                       reip.valider_regles(REGLES))
    stamp = reip.etape()
    s = reip.script_windows(ch, stamp)
    debut = s.index("@'\n") + 3
    incruste = json.loads(s[debut:s.index("\n'@", debut)])
    assert incruste == [{'mac': '00:50:56:aa:bb:01', 'old': {'ip': '10.1.20.15', 'prefix': 24},
                         'new': {'ip': '10.2.20.15', 'prefix': 24, 'gateway': '10.2.20.254',
                                 'dns': ['10.2.0.10', '10.2.0.11']}}]
    assert f"{stamp}.json" in s and 'PrefixOrigin' in s and 'Remove-NetIPAddress' in s
    assert f'{stamp}.json' in reip.script_windows_retour(stamp)


def test_methode_personnalisation_refusee_pour_windows():
    assert reip.methode_valide('invite', True) == 'invite'
    assert reip.methode_valide('personnalisation', False) == 'personnalisation'
    with pytest.raises(reip.ReipError, match='Sysprep'):
        reip.methode_valide('personnalisation', True)


def test_specification_linux():
    pytest.importorskip('pyVmomi')
    ch = reip.traduire([{'mac': '00:50:56:aa:bb:01', 'ip': '10.1.20.15', 'prefix': 24}],
                       reip.valider_regles(REGLES))
    spec = reip.specification_linux(ch, 'web-01')
    m = spec.nicSettingMap[0]
    assert (m.macAddress, m.adapter.ip.ipAddress, m.adapter.subnetMask, m.adapter.gateway) == \
        ('00:50:56:aa:bb:01', '10.2.20.15', '255.255.255.0', ['10.2.20.254'])
    assert spec.identity.hostName.name == 'web-01'
    assert list(spec.globalIPSettings.dnsServerList) == ['10.2.0.10', '10.2.0.11']
    with pytest.raises(reip.ReipError):
        reip.specification_linux(ch, 'web 01;')


def test_regles_enregistrees_et_journal(fresh_db):
    v = reip.poser_regles(REGLES, 'admin')
    assert reip.regles() == v
    assert reip.journal() == []
    with pytest.raises(reip.ReipError, match='inconnu'):
        reip.annuler('nope', 'admin')
    fresh_db.x("INSERT INTO reip_journal(id, vm_uuid, vm_name, moid, origin, method, windows, stamp, changes, state, "
               "at) VALUES('j1', 'u0', 'web-01', 'vm-9', 'plan p', 'invite', 0, NULL, '[]', 'échec', 1)")
    assert reip.journal('u0')[0]['changes'] == []
    with pytest.raises(reip.ReipError, match='rien à annuler'):
        reip.annuler('j1', 'admin')
