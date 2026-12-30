# SPDX-License-Identifier: AGPL-3.0-or-later
"""Droits de chaque route de kastel."""
from compte import navigateur

# ------------------------------------------------------------------------------------------- droits de chaque route
# sans identité : page d'entrée, santé, assistants (session d'installation), agents Hyper-V et plugin (leur propre jeton)
# fichiers préparés pour un téléchargement (jeton à usage unique dans l'adresse) ; À propos (version et licence)
PUBLIQUES = ('/health', '/', '/LICENSE', '/static/', '/dl/', '/api/v1/setup/appbackup/', '/api/v1/setup/machine', '/api/v1/hyperv/agent/', '/plugin/', '/api/v1/about')


def test_chaque_route_de_kastel_exige_un_role(fresh_db):
    """Aucune route de kastel n'est ouverte par oubli : sans identité, la réponse est 401 (ou un refus propre au canal)."""
    from kastel import auth
    from kastel.app import api, toutes_les_routes

    def garde(d) -> bool:
        return getattr(d.call, '__qualname__', '').startswith(auth.need.__name__) or any(garde(x) for x in d.dependencies)
    n, ouvertes = 0, []
    for r in toutes_les_routes(api.router):
        if not getattr(r, 'dependant', None) or not getattr(r, 'path', '').startswith('/'):
            continue
        n += 1
        if not garde(r.dependant):
            ouvertes.append(r.path)
    reste = sorted({p for p in ouvertes if not any(p == x or (x[-1] == '/' and x != '/' and p.startswith(x)) for x in PUBLIQUES)})
    assert n > 150 and reste == [], reste
    c = navigateur()
    assert c.post('/api/v1/setup/appbackup/files', json={}).status_code == 400
    assert c.get('/api/v1/setup/machine').status_code == 400
    assert c.get('/dl/inconnu').status_code == 404 and c.get('/api/v1/hyperv/agent/poll').status_code == 401
