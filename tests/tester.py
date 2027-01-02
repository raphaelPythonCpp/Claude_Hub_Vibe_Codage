#!/usr/bin/env python3
"""Essais locaux de tous les sites : niveaux, contournements, cookies, réglages, essais de mot de passe.

Usage : python3 tester.py [--dossier DOSSIER_DE_TRAVAIL]
Sans --dossier, tout est fait dans un dossier temporaire effacé à la fin.
"""
import argparse
import base64
import contextlib
import hashlib
import hmac
import html
import io
import json
import re
import shutil
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path

sys.dont_write_bytecode = True
import local  # noqa: E402
from local import CLE_TEST, HUB, Serveur, construire, deployer, mots_factices  # noqa: E402

NIVEAUX = ('admin', 'visiteur', 'famille')
reussis, echecs = 0, []


def verifier(condition, nom, detail=''):
    global reussis
    if condition:
        reussis += 1
    else:
        echecs.append(f'{nom} {detail}'.strip())
        print('  ÉCHEC ' + nom + (f'  -> {detail}' if detail else ''), flush=True)


def titre(texte):
    print(f'\n== {texte}  ({reussis} réussis, {len(echecs)} échecs)', flush=True)


def lire_site(dossier):
    """SITE tel qu'il est embarqué dans le _worker.js construit."""
    premiere = (dossier / 'public' / '_worker.js').read_text(encoding='utf-8').split('\n', 1)[0]
    return json.loads(premiere[len('const SITE = '):-1])


def attendus(site, niveau):
    if niveau == 'admin':
        return {c['id'] for c in site['contenus']}
    oui = {c['id'] for c in site['contenus'] if c['defaut'].get(niveau, c['defaut']['visiteur'])}
    return {c['id'] for c in site['contenus'] if c['id'] in oui and (not c.get('requiert') or c['requiert'] in oui)}


def version_attendue(site, logique, vus):
    return next((v for v in site['fichiers'][logique] if v['c'] in vus), None)


def champ(niveau, c):
    """Nom de la case d'un contenu dans le formulaire des réglages (clé à part s'il est sensible)."""
    return f'v|{niveau}|{c["id"]}' + ('!' if c.get('sensible') else '')


def url_de(logique):
    return '/c/' + urllib.parse.quote(logique)


def empreinte(octets):
    return hashlib.sha256(octets).hexdigest()[:24]


def blocs_affiches(corps):
    return set(re.findall(r'<section id="([^"]+)"', corps.decode('utf-8')))


def cases_cochees(corps):
    return {m.group(1) for m in re.finditer(r'<input type="checkbox" name="([^"]+)"[^>]*? checked>', corps.decode())}


def signer(cle, valeurs):
    texte = json.dumps(valeurs, separators=(',', ':'), ensure_ascii=False)
    return base64.urlsafe_b64encode(hmac.new(cle.encode(), texte.encode(), hashlib.sha256).digest()).decode().rstrip('=')


def cookie_forge(site, niveau, echeance, mdp, cle=CLE_TEST):
    return f'__Host-session={niveau}.{echeance}.{signer(cle, ["session", site, niveau, echeance, mdp])}'


# ---------------------------------------------------------------- données interdites au visiteur

def noms_du_classement():
    """Des résultats réels et de l'exemple : (chaînes « Prénom NOM », noms de famille). Aucun ne doit sortir pour un
    visiteur. Recherche volontairement distincte de celle de construire.py, pour la contrôler. Le troisième ensemble
    réunit établissements, communes et équipes."""
    dossier = construire.PROJETS / 'Classement_Courses'
    paires, familles, lieux = set(), set(), set()
    for fichier in [*(dossier / 'data').glob('*.js'), dossier / 'exploitation' / 'exemples' / 'sample.js']:
        texte = fichier.read_text(encoding='utf-8')
        for nom, prenom in re.findall(r'"nom":\s*"([^"]+)",\s*"prenom":\s*"([^"]+)"', texte):
            paires |= {f'{prenom} {nom}'.lower(), f'{nom} {prenom}'.lower()}
            familles.add(nom.lower())
        for lieu in re.findall(r'"(?:ecole|commune)":\s*"([^"]+)"', texte) + \
                re.findall(r'"nom":\s*"([^"]+)"(?!,\s*"prenom")', texte):
            if len(lieu) >= 4:
                lieux.add(lieu.lower())
    return paires, familles, lieux


def nom_trouve(texte, noms, mots_seuls=True):
    """Un nom du classement figure-t-il dans le texte ? Paire « prénom nom », ou nom seul dans un champ « nom »."""
    paires, familles, lieux = noms
    if not mots_seuls:  # image, vidéo, PDF : un mot isolé peut y sortir du hasard
        lieux = {x for x in lieux if ' ' in x}
    if any(x in texte and re.search(rf'(?<!\w){re.escape(x)}(?!\w)', texte) for x in lieux):
        return True
    return any(n in texte for n in paires) or any(
        v in familles for v in re.findall(r'(?<![a-z])nom\\?["\']?\s*:\s*\\?["\']([^"\'\\\n]+)', texte))


def texte_pur(octets):
    try:
        octets.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


def sources_du_classement():
    """Empreintes des fichiers de résultats : sans l'option, aucun ne doit être déployé."""
    dossier = construire.PROJETS / 'Classement_Courses'
    return {empreinte(f.read_bytes()) for f in [*(dossier / 'data').glob('CrossAcad*.js'),
                                                dossier / 'exploitation' / 'exemples' / 'sample.js']}


def fichiers_sensibles():
    """Empreintes des sources personnelles (santé, noms, message privé)."""
    p = construire.PROJETS
    sources = [p / 'Programme Entrainement' / 'plans_entrainement.html',
               *(p / 'Classement_Courses' / 'data').glob('*.js'),
               p / 'Classement_Courses' / 'exploitation' / 'exemples' / 'sample.js',
               *(HUB / 'captures' / 'programme-entrainement').glob('*.png'),
               HUB / 'captures' / 'bloqueur-format-vertical' / 'ecran.png']
    sources.remove(p / 'Classement_Courses' / 'data' / 'courses.js')  # liste des courses, sans nom
    return {empreinte(f.read_bytes()): f.name for f in sources}


# ---------------------------------------------------------------- essais d'un site

def sans_session(s, site, dossier):
    statut, e, corps = s.requete('GET', '/')
    verifier(statut == 200 and b'name="mdp"' in corps, f'{site["nom"]} : page de connexion', statut)
    verifier(not blocs_affiches(corps), f'{site["nom"]} : aucun contenu sans session')
    verifier('noindex' in e.get('x-robots-tag', '') and e.get('x-content-type-options') == 'nosniff',
             f'{site["nom"]} : en-têtes de sécurité', e)
    for logique in site['fichiers']:
        statut, e, corps = s.requete('GET', url_de(logique))
        verifier(statut == 303 and e.get('location', '').startswith('/?suite=') and not corps,
                 f'{site["nom"]} : sans session, {logique} fermé', (statut, e.get('location')))
    _, _, introuvable = s.requete('GET', '/page-qui-n-existe-pas')
    verifier(b'<h1>Introuvable</h1>' in introuvable, f'{site["nom"]} : page « Introuvable »')
    for alea in (p.name for p in (dossier / 'public' / 'f').iterdir()):
        statut, _, corps = s.requete('GET', f'/f/{alea}')
        verifier(statut == 404 and corps == introuvable, f'{site["nom"]} : fichier brut /f/… fermé', statut)
    for chemin in ('/_worker.js', '/wrangler.toml', '/.dev.vars', '/contenus.txt', '/index.html', '/public/_worker.js',
                   '/f/', '/c', '/favicon.ico', '/__proto__', '/reglages/'):
        statut, _, corps = s.requete('GET', chemin)
        verifier(statut in (303, 308, 404) and b'const SITE' not in corps and CLE_TEST.encode() not in corps,
                 f'{site["nom"]} : {chemin} fermé', statut)
    statut, e, _ = s.requete('GET', '/reglages')
    verifier(statut == 303, f'{site["nom"]} : réglages fermés sans session', statut)
    statut, _, _ = s.formulaire('/reglages', {'defaut': '1'})
    verifier(statut == 303, f'{site["nom"]} : écriture des réglages fermée sans session', statut)
    statut, _, _ = s.requete('GET', '/connexion')
    verifier(statut == 303, f'{site["nom"]} : GET /connexion redirige', statut)
    for methode in ('PUT', 'DELETE', 'OPTIONS', 'PATCH', 'TRACE'):
        statut, _, _ = s.requete(methode, '/')
        verifier(statut in (405, 501), f'{site["nom"]} : méthode {methode} refusée', statut)


def connexions(s, site, mots):
    nom = site['nom']
    cookies = {}
    for i, niveau in enumerate(NIVEAUX):
        statut, e, jeton = s.connexion(mots[f'MDP_{niveau.upper()}'], ip=f'10.0.0.{i}')
        attributs = e.get('set-cookie', '')
        verifier(statut == 303 and jeton and jeton.startswith(f'__Host-session={niveau}.'),
                 f'{nom} : connexion {niveau}', (statut, attributs[:40]))
        verifier(all(a in attributs for a in ('HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/')),
                 f'{nom} : attributs du cookie', attributs[-90:])
        cookies[niveau] = jeton
    for i, faux in enumerate(['mauvais', 'undefined', '', mots['MDP_ADMIN'] + ' ', mots['MDP_ADMIN'].upper(),
                              CLE_TEST, 'x' * 500]):
        statut, e, jeton = s.connexion(faux, ip=f'10.1.{i}.1')
        verifier(statut == 401 and not jeton, f'{nom} : mot de passe refusé n°{i}', statut)
    for origine in (False, 'https://ailleurs.example', 'null', s.base + '.example'):
        statut, _, jeton = s.connexion(mots['MDP_ADMIN'], ip='10.2.0.1', origine=origine)
        verifier(statut == 403 and not jeton, f'{nom} : connexion sans origine correcte refusée ({origine})', statut)
    for i, (suite, voulu) in enumerate([('//mal.example', '/'), ('https://mal.example', '/'), ('/\\mal.example', '/'),
                                        ('/c/a\r\nSet-Cookie: x=1', '/'), ('javascript:alert(1)', '/'),
                                        ('/reglages', '/reglages'), ('/c/index.html?a=1', '/c/index.html?a=1')]):
        statut, e, _ = s.connexion(mots['MDP_VISITEUR'], ip=f'10.3.{i}.1', suite=suite)
        verifier(statut == 303 and e.get('location') == voulu, f'{nom} : retour après connexion {suite!r}',
                 e.get('location'))
    statut, _, corps = s.requete('GET', '/?suite=' + urllib.parse.quote('"><script>alert(1)</script>'))
    verifier(b'<script>alert' not in corps, f'{nom} : paramètre non injecté dans la page')
    return cookies


def categories_et_apercus(texte, site, vus, quoi):
    """Hub : un titre par catégorie qui a une carte visible, et un aperçu seulement pour les cartes qui le montrent."""
    cartes = [c for c in site['contenus'] if c['type'] == 'projet' and c['id'] in vus]
    titres = re.findall(r'<h2>([^<]*)</h2>', texte)
    verifier(sorted(titres) == sorted({c['categorie'] for c in cartes}), f'{quoi}, catégories affichées', titres)
    images, voulues = texte.count('<img src='), sum(1 for c in cartes if c.get('apercu') in vus)
    verifier(images == voulues, f'{quoi}, aperçus affichés', (images, voulues))


def matrice(s, site, cookies):
    """Chaque niveau : accueil et chaque fichier, comparés à l'octet près à ce qu'il a le droit de voir."""
    nom = site['nom']
    for niveau in NIVEAUX:
        vus = attendus(site, niveau)
        statut, e, corps = s.requete('GET', '/', cookie=cookies[niveau])
        directe = next((p for p in site['direct'] if version_attendue(site, p, vus)), None)
        if directe:
            verifier(statut == 303 and e.get('location') == url_de(directe), f'{nom} : page ouverte pour {niveau}',
                     (statut, e.get('location')))
        voulus = {c['id'] for c in site['contenus'] if c['id'] in vus and c['type'] not in ('apercu', 'donnees')}
        if not directe:
            verifier(statut == 200 and blocs_affiches(corps) == voulus, f'{nom} : accueil {niveau}',
                     (statut, blocs_affiches(corps) ^ voulus))
            verifier((b'href="/reglages"' in corps) == (niveau == 'admin'), f'{nom} : lien des réglages {niveau}')
        texte = html.unescape(corps.decode())
        if site['hub']:
            categories_et_apercus(texte, site, vus, f'{nom} : {niveau}')
        for c in site['contenus']:
            if c['id'] not in vus:
                secrets_ = [c.get('url'), *(url_de(e['chemin']) for e in c.get('elements', []))]
                autres = {url_de(e['chemin']) for d in site['contenus'] if d['id'] in vus for e in d.get('elements', [])}
                autres |= {d.get('url') for d in site['contenus'] if d['id'] in vus}
                verifier(not any(x and x not in autres and f'"{x}"' in texte for x in secrets_),
                         f'{nom} : {c["id"]} absent de l’accueil {niveau}')
        for logique in site['fichiers']:
            v = version_attendue(site, logique, vus)
            statut, e, corps = s.requete('GET', url_de(logique), cookie=cookies[niveau])
            if v:
                verifier(statut == 200 and empreinte(corps) == v['e'] and e.get('content-type') == v['t'],
                         f'{nom} : {niveau} reçoit {logique}', (statut, len(corps), e.get('content-type')))
                verifier('private' in e.get('cache-control', '') and v['a'] not in str(e),
                         f'{nom} : en-têtes de {logique}', e)
            else:
                verifier(statut == 404 and empreinte(corps) not in {x['e'] for x in site['fichiers'][logique]},
                         f'{nom} : {niveau} ne reçoit pas {logique}', (statut, len(corps)))


def variantes(logique, alea):
    """Façons détournées de demander un fichier."""
    q = urllib.parse.quote(logique)
    tout_code = ''.join(f'%{b:02X}' for b in logique.encode())
    double = ''.join(f'%25{b:02X}' for b in logique.encode())
    dossier, _, fin = q.rpartition('/')
    v = [f'/c/{tout_code}', f'/c/{double}', f'/c/x/../{q}', f'/c/%2e%2e/c/{q}', f'/c/..%2f{q}', f'/c/%2e%2e%2f{q}',
         f'/c//{q}', f'/c/./{q}', f'/c/{q}/', f'/c/{q}%00', f'/c/{q}%20', f'/c/{q}.', f'/c/{q}?a=1', f'/c/{q}#a',
         f'/C/{q}', f'/c/{q.upper()}', f'/c/{q.lower()}', f'/c\\{q}', f'/c/%5c..%5c{q}', f'/{q}', f'//c/{q}',
         f'/c/{q};a', f'/c/{q}%3f', f'/c/{q}%23', f'/x/../c/{q}', f'/reglages/../c/{q}', f'/connexion/../c/{q}',
         f'/c/{q}::$DATA', f'/f/{alea}', f'/c/f/{alea}', f'/c/../f/{alea}', f'/c/%2e%2e/f/{alea}',
         f'/c/{alea}', f'http://127.0.0.1/c/{q}']
    if dossier:
        v += [f'/c/{dossier}%2F{fin}', f'/c/{dossier}%5C{fin}', f'/c/{dossier}/./{fin}', f'/c/{dossier}/x/../{fin}']
    return v


def contournements(s, site, cookies):
    """Visiteur et sans session : aucune écriture détournée ne donne un fichier caché."""
    nom = site['nom']
    vus = attendus(site, 'visiteur')
    tous = {v['e'] for versions in site['fichiers'].values() for v in versions}
    ferme = tous <= {v['e'] for l in site['fichiers'] for v in [version_attendue(site, l, vus)] if v}
    if ferme:  # rien de caché par défaut : tout retirer au visiteur, sinon ces essais ne peuvent pas échouer
        statut, _, _ = s.formulaire('/reglages', {}, cookie=cookies['admin'])
        verifier(statut == 303, f'{nom} : tout fermé avant les contournements', statut)
        vus = set()
    permis = {v['e'] for l in site['fichiers'] for v in [version_attendue(site, l, vus)] if v}
    caches = tous - permis
    verifier(bool(caches), f'{nom} : il y a des fichiers cachés à attaquer')
    cibles = {}
    for logique, versions in site['fichiers'].items():
        for v in versions:
            if v['e'] in caches:
                cibles.setdefault(v['e'], (logique, v))
    echantillon = list(cibles.values())
    if len(echantillon) > 6:
        echantillon = echantillon[:: max(1, len(echantillon) // 6)][:8]
    for logique, v in echantillon:
        for chemin in variantes(logique, v['a']):
            for cookie, interdit in ((cookies['visiteur'], caches), (None, permis | caches)):
                try:
                    statut, _, corps = s.requete('GET', chemin, cookie=cookie)
                except Exception as e:
                    verifier(False, f'{nom} : détour {chemin} sans réponse', repr(e))
                    continue
                verifier(empreinte(corps) not in interdit and b'const SITE' not in corps,
                         f'{nom} : détour {"visiteur" if cookie else "sans session"} {chemin}', (statut, len(corps)))
        if v['e'] not in caches:
            continue
        base = {'cookie': cookies['visiteur']}
        for entetes in ({'Range': 'bytes=0-10'}, {'If-None-Match': f'"{v["e"]}"'}, {'X-Original-URL': '/reglages'},
                        {'X-Rewrite-URL': url_de(logique)}, {'X-Forwarded-Host': 'admin'}, {'Range': 'bytes=-5'}):
            statut, _, corps = s.requete('GET', url_de(logique), entetes, **base)
            verifier(statut == 404, f'{nom} : {logique} avec {list(entetes)[0]}', statut)
        statut, _, corps = s.requete('HEAD', url_de(logique), **base)
        verifier(statut == 404 and not corps, f'{nom} : HEAD sur {logique} caché', statut)
        statut, _, _ = s.formulaire(url_de(logique), {}, cookie=cookies['visiteur'])
        verifier(statut == 404, f'{nom} : POST sur {logique} caché', statut)
    index = 'index.html' in site['fichiers'] and version_attendue(site, 'index.html', vus)
    statut, _, _ = s.requete('GET', '/c/', cookie=cookies['visiteur'])
    verifier(statut == (200 if index else 404), f'{nom} : /c/', statut)
    for chemin in ('/c/__proto__', '/c/constructor', '/c/toString', '/c/hasOwnProperty', '/c/%', '/c/%zz',
                   '/c/%c0%ae%c0%ae/x', '/c/' + 'a/' * 200):
        statut, _, corps = s.requete('GET', chemin, cookie=cookies['visiteur'])
        verifier(statut in (303, 404) and b'const SITE' not in corps, f'{nom} : {chemin[:30]}', statut)
    if ferme:
        s.formulaire('/reglages', {'defaut': '1'}, cookie=cookies['admin'])


def cookies_falsifies(s, site, mots, cookies):
    nom = site['nom']
    cible = next((l for l in site['fichiers'] if not version_attendue(site, l, attendus(site, 'visiteur'))), None)
    _, niveau_echeance = cookies['visiteur'].split('=', 1)
    niveau, echeance, sig = niveau_echeance.split('.')
    futur = int(time.time()) + 3600
    faux = {
        'niveau changé en admin': f'__Host-session=admin.{echeance}.{sig}',
        'échéance changée': f'__Host-session=visiteur.{int(echeance) + 1}.{sig}',
        'signature tronquée': cookies['admin'][:-1],
        'signature vide': f'__Host-session=admin.{futur}.',
        'sans le préfixe __Host-': cookies['admin'].replace('__Host-', ''),
        'niveau inconnu': cookie_forge(nom, 'root', futur, mots['MDP_ADMIN']),
        'niveau __proto__': cookie_forge(nom, '__proto__', futur, mots['MDP_ADMIN']),
        'niveau constructor': cookie_forge(nom, 'constructor', futur, mots['MDP_ADMIN']),
        'mauvaise clé': cookie_forge(nom, 'admin', futur, mots['MDP_ADMIN'], cle='x' * 40),
        'mauvais mot de passe': cookie_forge(nom, 'admin', futur, mots['MDP_VISITEUR']),
        'autre site': cookie_forge('autre-site', 'admin', futur, mots['MDP_ADMIN']),
        'échu': cookie_forge(nom, 'admin', int(time.time()) - 5, mots['MDP_ADMIN']),
    }
    for quoi, c in faux.items():
        statut, _, corps = s.requete('GET', '/reglages', cookie=c)
        verifier(statut == 303, f'{nom} : cookie refusé ({quoi})', statut)
        if cible:
            statut, _, _ = s.requete('GET', url_de(cible), cookie=c)
            verifier(statut == 303, f'{nom} : {cible} fermé au cookie « {quoi} »', statut)
    statut, _, _ = s.requete('GET', '/reglages', cookie=cookie_forge(nom, 'admin', futur, mots['MDP_ADMIN']))
    verifier(statut == 200, f'{nom} : témoin, un cookie correct est accepté (le calcul du test est juste)', statut)
    statut, e, _ = s.formulaire('/deconnexion', {}, cookie=cookies['visiteur'])
    verifier(statut == 303 and 'Max-Age=0' in e.get('set-cookie', ''), f'{nom} : déconnexion', statut)
    statut, _, _ = s.formulaire('/deconnexion', {}, cookie=cookies['visiteur'], origine='https://mal.example')
    verifier(statut == 403, f'{nom} : déconnexion depuis un autre site refusée', statut)


def reglages(s, site, cookies, travail, dossier):
    nom = site['nom']
    admin = cookies['admin']
    statut, _, corps = s.requete('GET', '/reglages', cookie=admin)
    defaut = {champ(n, c) for n in ('visiteur', 'famille') for c in site['contenus']
              if c['defaut'].get(n, c['defaut']['visiteur'])}
    verifier(statut == 200 and cases_cochees(corps) == defaut, f'{nom} : réglages par défaut affichés',
             cases_cochees(corps) ^ defaut)
    for c in site['contenus']:
        if c.get('sensible'):
            verifier(html.escape(c['sensible']) in html.unescape(corps.decode()) or c['sensible'] in html.unescape(
                corps.decode()), f'{nom} : avertissement « données personnelles » sur {c["id"]}')
    for niveau in ('visiteur', 'famille'):
        statut, _, _ = s.requete('GET', '/reglages', cookie=cookies[niveau])
        verifier(statut == 404, f'{nom} : réglages interdits au niveau {niveau}', statut)
        statut, _, _ = s.formulaire('/reglages', {f'v|{niveau}|{site["contenus"][0]["id"]}': 'on'},
                                    cookie=cookies[niveau])
        verifier(statut == 404, f'{nom} : écriture interdite au niveau {niveau}', statut)

    tout_visiteur = {champ('visiteur', c): 'on' for c in site['contenus']}
    for origine in (False, 'https://mal.example', 'null'):
        statut, _, _ = s.formulaire('/reglages', tout_visiteur, cookie=admin, origine=origine)
        verifier(statut == 403, f'{nom} : réglages refusés depuis une autre origine ({origine})', statut)
    verifier(local.sql(travail, dossier, f"SELECT COUNT(*) AS n FROM reglages WHERE site='{nom}'")[0]['n'] == 0,
             f'{nom} : rien n’a été écrit par les requêtes refusées')

    # Tout donner au visiteur, rien à « famille ».
    statut, e, _ = s.formulaire('/reglages', tout_visiteur, cookie=admin)
    verifier(statut == 303 and e.get('location') == '/reglages?ok=1', f'{nom} : enregistrement', statut)
    for logique in site['fichiers']:
        statut, _, corps = s.requete('GET', url_de(logique), cookie=cookies['visiteur'])
        v = version_attendue(site, logique, {c['id'] for c in site['contenus']})
        verifier(statut == 200 and empreinte(corps) == v['e'], f'{nom} : accordé au visiteur, {logique}', statut)
        statut, _, _ = s.requete('GET', url_de(logique), cookie=cookies['famille'])
        verifier(statut == 404, f'{nom} : retiré à famille, {logique}', statut)
    _, _, corps = s.requete('GET', '/', cookie=cookies['famille'])
    verifier(not blocs_affiches(corps) and 'Rien à afficher'.encode() in corps, f'{nom} : famille ne voit plus rien')
    lignes = local.sql(travail, dossier, f"SELECT niveau, contenu, visible FROM reglages WHERE site='{nom}'")
    ecarts = {(n, c['id']) for n in ('visiteur', 'famille') for c in site['contenus']
              if (n == 'visiteur') != c['defaut'].get(n, c['defaut']['visiteur'])}
    verifier({(l['niveau'], l['contenu'].rstrip('!')) for l in lignes} == ecarts,
             f'{nom} : seuls les écarts sont en base', len(lignes))
    sensibles_ = {c['id'] for c in site['contenus'] if c.get('sensible')}
    verifier(all(l['contenu'].endswith('!') == (l['contenu'].rstrip('!') in sensibles_) for l in lignes),
             f'{nom} : clé distincte pour les contenus sensibles')

    # Tout retirer au visiteur.
    s.formulaire('/reglages', {}, cookie=admin)
    for logique in site['fichiers']:
        statut, _, _ = s.requete('GET', url_de(logique), cookie=cookies['visiteur'])
        verifier(statut == 404, f'{nom} : tout retiré, {logique}', statut)
        statut, _, _ = s.requete('GET', url_de(logique), cookie=admin)
        verifier(statut == 200, f'{nom} : l’administrateur voit toujours {logique}', statut)

    # Hub : toute une catégorie cachée perd son titre ; une carte sans aperçu reste, sans image.
    if site['hub']:
        cartes = [c for c in site['contenus'] if c['type'] == 'projet']
        absente = cartes[-1]['categorie']
        ids = {c['id'] for c in cartes if c['categorie'] != absente}
        coches = {champ('visiteur', c): 'on' for c in site['contenus'] if c['id'] in ids}
        s.formulaire('/reglages', coches, cookie=admin)
        _, _, corps = s.requete('GET', '/', cookie=cookies['visiteur'])
        texte = html.unescape(corps.decode())
        verifier(blocs_affiches(corps) == ids and f'<h2>{absente}</h2>' not in texte,
                 f'{nom} : catégorie entièrement cachée', blocs_affiches(corps) ^ ids)
        categories_et_apercus(texte, site, ids, f'{nom} : visiteur sans aperçus')

    # Une carte cachée emporte son aperçu, même coché.
    for c in site['contenus']:
        if c.get('requiert'):
            s.formulaire('/reglages', {champ('visiteur', c): 'on'}, cookie=admin)
            logique = c['elements'][0]['chemin']
            statut, _, _ = s.requete('GET', url_de(logique), cookie=cookies['visiteur'])
            verifier(statut == 404, f'{nom} : {c["id"]} suit sa carte', statut)
            break

    s.formulaire('/reglages', {'defaut': '1'}, cookie=admin)
    _, _, corps = s.requete('GET', '/reglages', cookie=admin)
    verifier(cases_cochees(corps) == defaut, f'{nom} : retour aux valeurs par défaut')
    verifier(local.sql(travail, dossier, f"SELECT COUNT(*) AS n FROM reglages WHERE site='{nom}'")[0]['n'] == 0,
             f'{nom} : base vidée de ses réglages')


def personnel(s, site, cookies, noms, sensibles):
    """Visiteur (réglages par défaut) : ni nom de personne, ni source sensible, nulle part."""
    nom = site['nom']
    for niveau in ('visiteur', 'famille'):
        _, _, accueil = s.requete('GET', '/', cookie=cookies[niveau])
        corps_recus = [('/', accueil)]
        traductions = site.get('traductions', {})
        for langue, balise in () if site['direct'] else (('en', 'en-GB'), ('zh', 'zh-CN')):  # « / » y redirige
            _, _, corps = s.requete('GET', '/', cookie=f'{cookies[niveau]}; langue={langue}')
            voulue = balise if langue in traductions else 'fr'
            verifier(f'<html lang="{voulue}">'.encode() in corps and
                     (b'data-menu="langue"' in corps) == bool(traductions),
                     f'{nom} : langue demandée « {langue} » → {voulue} ({niveau})')
            corps_recus.append((f'/ {langue}', corps))
        _, _, corps = s.requete('GET', '/', {'Accept-Language': 'de-DE,de;q=0.9,zh;q=0.5'}, cookie=cookies[niveau])
        verifier(bool(site['direct']) or (b'<html lang="zh-CN">' if traductions else b'<html lang="fr">') in corps,
                 f'{nom} : langue du navigateur ({niveau})')
        for logique in site['fichiers']:
            statut, _, corps = s.requete('GET', url_de(logique), cookie=cookies[niveau])
            if statut == 200:
                corps_recus.append((logique, corps))
        for logique, corps in corps_recus:
            verifier(empreinte(corps) not in sensibles, f'{nom} : {niveau} ne reçoit aucune source sensible', logique)
            texte = corps.decode('utf-8', 'ignore').lower()
            verifier(not nom_trouve(texte, noms, texte_pur(corps)),
                     f'{nom} : aucun nom du classement dans {logique} ({niveau})')
            # seule exception : la mention IA du site (consigne commune), au texte exact, dans chacune de ses langues
            for mention in (v.get(cle) for v in (site, *site.get('traductions', {}).values())
                            for cle in ('mention', 'mention_detail')):
                if mention:
                    texte = texte.replace(mention.lower(), '')
            verifier(not re.search(r'(?!)', texte),
                     f'{nom} : aucun nom de l’auteur dans {logique} ({niveau})')


def plages(s, site, cookies):
    logique = next((l for l, v in site['fichiers'].items() if v[0]['t'].startswith('video/')), None)
    if not logique:
        return
    nom = site['nom']
    c = cookies['visiteur']
    _, _, tout = s.requete('GET', url_de(logique), cookie=c)
    n = len(tout)
    cas = [('bytes=0-99', 206, tout[:100]), ('bytes=100-', 206, tout[100:]), ('bytes=-100', 206, tout[-100:]),
           (f'bytes={n - 1}-{n + 50}', 206, tout[-1:]), (f'bytes={n}-', 416, b''), ('bytes=5-2', 416, b''),
           ('bytes=a-b', 200, tout), ('bytes=0-1,5-6', 200, tout), ('items=0-1', 200, tout), ('bytes=-0', 416, b''),
           ('bytes=1000000-1000999', 206, tout[1000000:1001000]), (f'bytes={n // 2}-', 206, tout[n // 2:]),
           (f'bytes=65535-{n - 2}', 206, tout[65535:n - 1])]
    for plage, voulu, contenu_ in [x for x in cas if n > 1001000 or '1000000' not in x[0]]:
        statut, e, corps = s.requete('GET', url_de(logique), {'Range': plage}, cookie=c)
        verifier(statut == voulu and corps == contenu_, f'{nom} : plage {plage}', (statut, len(corps)))
    for _ in range(5):  # le navigateur abandonne une lecture quand on se déplace dans la vidéo
        h = HTTPConnection('127.0.0.1', s.port, timeout=30)
        h.request('GET', url_de(logique), headers={'Cookie': c, 'Range': 'bytes=10-'})
        verifier(h.getresponse().read(100) == tout[10:110], f'{nom} : lecture abandonnée')
        h.close()
    with ThreadPoolExecutor(6) as g:
        recus = list(g.map(lambda i: s.requete('GET', url_de(logique), {'Range': f'bytes={i * 999999}-{i * 999999 + 70000}'},
                                                cookie=c)[2], range(6)))
    verifier(all(r == tout[i * 999999:i * 999999 + 70001] for i, r in enumerate(recus) if i * 999999 < n),
             f'{nom} : plages simultanées')
    statut, _, _ = s.requete('GET', url_de(logique), {'Range': 'bytes=0-9', 'If-Range': '"autre"'}, cookie=c)
    verifier(statut == 200, f'{nom} : If-Range périmé', statut)
    _, e, _ = s.requete('GET', url_de(logique), cookie=c)
    statut, _, corps = s.requete('GET', url_de(logique), {'If-None-Match': e['etag']}, cookie=c)
    verifier(statut == 304 and not corps, f'{nom} : revalidation 304', statut)
    statut, _, corps = s.requete('GET', url_de(logique), {'If-None-Match': e['etag']})
    verifier(statut == 303, f'{nom} : pas de 304 sans session', statut)
    statut, e, corps = s.requete('HEAD', url_de(logique), cookie=c)
    verifier(statut == 200 and e.get('content-length') == str(n) and not corps, f'{nom} : HEAD', (statut, e))


# ---------------------------------------------------------------- refus de construction

def refus_de_construction(travail):
    titre('la construction refuse ce qui ferait fuiter')
    config = construire.lire_json(HUB / 'sites.json')
    manifestes = {p.stem: construire.lire_json(p) for p in (HUB / 'manifestes').glob('*.json')}
    manifestes['essai-traduit'] = construire.lire_json(local.TRADUIT)
    proteges = construire.noms_proteges(manifestes)
    paires, _, lieux = noms_du_classement()
    un_nom = sorted(paires)[0]

    def essai(quoi, nom_site, attendu, modifier):
        m = json.loads(json.dumps(manifestes[nom_site]))
        modifier(m)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                construire.construire_site(m, travail / 'refus', config, {}, proteges)
        except construire.Erreur as e:
            verifier(attendu in str(e) and un_nom not in str(e).lower(), f'refus : {quoi}', str(e)[:200])
        else:
            verifier(False, f'refus : {quoi}', 'construction acceptée')

    def contenu(m, ident):
        return next(c for c in m['contenus'] if c['id'] == ident)

    def sans_remplacement(m):
        outils = contenu(m, 'outils')
        outils['fichiers'] = [f['de'] if isinstance(f, dict) and 'remplacer' in f else f for f in outils['fichiers']]

    def regle_perimee(m):
        for f in contenu(m, 'outils')['fichiers']:
            if isinstance(f, dict) and 'remplacer' in f:
                f['remplacer'] = [['motif absent du fichier', '']]

    essai('nom d’élève dans un fichier visible', 'classement-courses', 'nom tiré des données', sans_remplacement)
    un_lieu = sorted(lieux, key=len)[-1]
    essai('établissement ou commune dans un texte', 'manim', 'nom tiré des données',
          lambda m: contenu(m, 'presentation').__setitem__('paragraphes', [f'Course à {un_lieu}.']))
    essai('règle de remplacement qui ne trouve rien', 'classement-courses', 'ne trouve plus rien', regle_perimee)
    essai('nom d’élève dans un texte', 'manim', 'nom tiré des données',
          lambda m: contenu(m, 'presentation').__setitem__('paragraphes', [f'Bravo {un_nom} !']))
    un_mot = next(x for x in sorted(lieux) if len(x) >= 4 and re.fullmatch(r'[a-z]+', x))
    hasard = b'\x89\x00\xff ' + un_mot.encode() + b' \xfe\x00'
    verifier(not proteges.present(hasard.decode('utf-8', 'ignore'), False) and proteges.present(f'à {un_mot} hier'),
             'un mot seul ne bloque pas un fichier binaire, mais bloque un texte')

    essai('traduction oubliée', 'essai-traduit', 'traduction « zh » incomplète',
          lambda m: contenu(m, 'captures')['zh']['noms'].pop())
    essai('nom de personne dans une traduction', 'essai-traduit', 'contient un nom',
          lambda m: contenu(m, 'presentation')['en']['paragraphes'].__setitem__(0, m['traductions']['en']['mention']))
    essai('contenu sensible ouvert au visiteur', 'programme-entrainement', 'sensible',
          lambda m: contenu(m, 'plans').__setitem__('visiteur', True))
    essai('contenu sensible ouvert à un autre niveau', 'programme-entrainement', 'sensible',
          lambda m: contenu(m, 'plans').__setitem__('niveaux', {'famille': True}))
    essai('fichier interdit (prive*)', 'manim', 'interdit',
          lambda m: contenu(m, 'code').__setitem__('fichiers', ['@PRIVE.json']))


# ---------------------------------------------------------------- adresse de production, niveaux, clés sensibles

def adresse_et_niveaux(travail):
    titre('adresse de production, niveau non déclaré, réglage d’un contenu devenu sensible')
    nom = 'programme-entrainement'
    hote = f'{nom}.pages.dev'
    with contextlib.redirect_stdout(io.StringIO()):
        dossier = construire.construire([nom], travail / 'production', adresses={'sites': {nom: 'https://' + hote}},
                                        niveaux=['admin', 'visiteur'])[nom]
    mots = mots_factices(nom)
    local.sql(travail, dossier, 'DELETE FROM essais')
    local.sql(travail, dossier, f"DELETE FROM reglages WHERE site='{nom}'")
    with Serveur(travail, dossier, mots) as s:
        for autre in (None, f'0a1b2c3d.{hote}', f'{hote}.example', 'localhost'):
            entetes = {'Host': autre} if autre else {}
            for chemin in ('/', '/c/plans_entrainement.html', '/reglages'):
                verifier(s.requete('GET', chemin, entetes)[0] == 404, f'hôte {autre or "local"} refusé : {chemin}')
        bon = {'Host': hote}
        statut, _, corps = s.requete('GET', '/', bon)
        verifier(statut == 200 and b'name="mdp"' in corps, 'adresse de production acceptée', statut)

        def entrer(mdp):
            statut, e, _ = s.formulaire('/connexion', {'mdp': mdp}, origine=f'http://{hote}', entetes=bon)
            return statut, e.get('set-cookie', '').split(';')[0]

        statut, admin = entrer(mots['MDP_ADMIN'])
        verifier(statut == 303 and admin, 'connexion à l’adresse de production', statut)
        _, visiteur = entrer(mots['MDP_VISITEUR'])
        statut, jeton = entrer(mots['MDP_FAMILLE'])
        verifier(statut == 401 and not jeton, 'secret d’un niveau non déclaré : sans effet', statut)
        futur = int(time.time()) + 3600
        forge = cookie_forge(nom, 'famille', futur, mots['MDP_FAMILLE'])
        verifier(s.requete('GET', '/c/plans_entrainement.html', bon, cookie=forge)[0] == 303,
                 'cookie d’un niveau non déclaré refusé')
        _, _, corps = s.requete('GET', '/reglages', bon, cookie=admin)
        verifier(b'|famille|' not in corps and b'|visiteur|' in corps, 'réglages : seuls les niveaux déclarés')

        def plans():
            return s.requete('GET', '/c/plans_entrainement.html', bon, cookie=visiteur)[0]

        ligne = f"INSERT INTO reglages (site, niveau, contenu, visible, maj) VALUES ('{nom}', 'visiteur', '{{}}', 1, 0)"
        local.sql(travail, dossier, ligne.format('plans'))
        verifier(plans() == 404, 'réglage enregistré avant que le contenu soit sensible : ignoré')
        local.sql(travail, dossier, ligne.format('plans!'))
        verifier(plans() == 200, 'réglage enregistré en connaissance de cause : appliqué')
    local.sql(travail, dossier, f"DELETE FROM reglages WHERE site='{nom}'")


def visiteur_retire(travail):
    titre('niveau visiteur retiré de PRIVE.json')
    nom = 'manim'
    d = travail / 'sans-visiteur'
    d.mkdir(exist_ok=True)
    (d / 'PRIVE.json').write_text(json.dumps({'formats': {'admin': 'adm-factice-{nom}', 'visiteur': 'vis-factice-{nom}'},
                                              'sites': {nom: {'visiteur': ''}}}), encoding='utf-8')
    vrai = construire.PRIVE
    try:
        construire.PRIVE = d / 'PRIVE.json'
        with contextlib.redirect_stdout(io.StringIO()):
            dossier = construire.construire([nom], d / 'sites', adresses={})[nom]
    finally:
        construire.PRIVE = vrai
    site = lire_site(dossier)
    verifier(site['niveaux'] == ['admin'], 'niveaux sans le visiteur', site['niveaux'])
    mots = mots_factices(nom)
    local.sql(travail, dossier, 'DELETE FROM essais')
    with Serveur(travail, dossier, mots) as s:
        statut, _, jeton = s.connexion(mots['MDP_VISITEUR'])
        verifier(statut == 401 and not jeton, 'ancien secret visiteur : sans effet', statut)
        futur = int(time.time()) + 3600
        forge = cookie_forge(nom, 'visiteur', futur, mots['MDP_VISITEUR'])
        verifier(s.requete('GET', '/c/captures/titre.png', cookie=forge)[0] == 303, 'ancienne session visiteur fermée')
        verifier(s.connexion(mots['MDP_ADMIN'])[0] == 303, 'l’administrateur entre toujours')
    local.sql(travail, dossier, 'DELETE FROM essais')


# ---------------------------------------------------------------- déploiement simulé

def deploiement_simule(travail):
    titre('déploiement simulé (faux Cloudflare, rien n’est envoyé)')
    d = travail / 'deploiement'
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    (d / 'PRIVE.json').write_text(json.dumps({'formats': {'admin': 'adm-factice-{nom}', 'visiteur': 'vis-factice-{nom}'},
                                              'sites': {}}), encoding='utf-8')
    appels, projets, pages = [], {}, {}
    base_id = '11111111-2222-3333-4444-555555555555'

    pannes = set()  # « fail_open » : le réglage est ignoré ; « ouvert » : un contenu répond sans session

    class Faux:
        def __init__(self, env):
            pass

        def api(self, methode, chemin, corps=None, absent_ok=False):
            appels.append(('api', methode, chemin, corps))
            if chemin.startswith('/d1/database'):
                if chemin.endswith('/query'):
                    return []
                return [] if methode == 'GET' else {'uuid': base_id, 'name': corps['name']}
            if methode == 'POST':
                n = corps['name']
                projets[n] = {'subdomain': f'{n}-x1.pages.dev', 'production_branch': corps['production_branch'],
                              'deployment_configs': {'production': {'fail_open': True, 'env_vars': {}}}}
                return projets[n]
            n = chemin.rsplit('/', 1)[-1]
            if methode == 'PATCH' and 'fail_open' not in pannes:
                projets[n]['deployment_configs']['production'].update(corps['deployment_configs']['production'])
            return projets.get(n)

        def lancer(self, *args, entree=None, dossier=None):
            appels.append(('wrangler', args, entree, Path(dossier).name if dossier else None))
            if args[:2] == ('pages', 'deploy'):
                n = args[args.index('--project-name') + 1]
                pages[n] = lire_site(Path(dossier))
                verifier(base_id in (Path(dossier) / 'wrangler.toml').read_text(), f'{n} : base D1 dans wrangler.toml')
            return ''

    def faux_curl(*args):
        cible = args[-1]
        if 'ouvert' in pannes and cible.endswith('/c/index.html'):
            return '200'
        if 'github.com' in cible:
            return '404' if cible.endswith('Claude_Manim') else '200'
        return {'/c/index.html': '303', '/f/0': '404', '/connexion': '303'}.get(
            next((f for f in ('/c/index.html', '/f/0', '/connexion') if cible.endswith(f)), ''), '200')

    def lancer_deployer(*args):
        sortie = io.StringIO()
        anciens = sys.argv
        sys.argv = ['deployer.py', *args]
        try:
            with contextlib.redirect_stdout(sortie):
                deployer.main()
            return None, sortie.getvalue()
        except (deployer.Echec, construire.Erreur) as e:
            return str(e), sortie.getvalue()
        finally:
            sys.argv = anciens

    vrais = {(m, a): getattr(m, a) for m, a in [(deployer, 'Cloudflare'), (deployer, 'acces'), (deployer, 'curl'),
                                                 (deployer, 'ADRESSES'), (deployer, 'PRIVE'), (deployer, 'SORTIE'),
                                                 (construire, 'PRIVE')]}
    try:
        deployer.Cloudflare, deployer.acces, deployer.curl = Faux, dict, faux_curl
        deployer.ADRESSES, deployer.PRIVE, deployer.SORTIE = d / 'adresses.json', d / 'PRIVE.json', d / 'construction'
        construire.PRIVE = d / 'PRIVE.json'

        # un site par manifeste, plus le hub
        nb = 1 + sum((HUB / 'manifestes' / f'{n}.json').exists()
                     for n in construire.ordre(construire.lire_json(HUB / 'sites.json')))
        erreur, texte = lancer_deployer('--executer')
        verifier(erreur is None, 'déploiement simulé sans erreur', erreur)
        verifier(texte.count('contrôle réussi') == nb, 'contrôles en ligne simulés', texte[-600:])
        verifier('Claude_Manim' in texte and texte.count('lien sans réponse') == 1,
                 'lien GitHub manquant signalé')
        cles = json.loads((d / 'PRIVE.json').read_text())['cles_signature']
        secrets_ = [(a[1][a[1].index('--project-name') + 1], a[1][3], a[2].strip()) for a in appels
                    if a[0] == 'wrangler' and a[1][:3] == ('pages', 'secret', 'put')]
        verifier(len(secrets_) == 3 * nb and len(set(cles.values())) == nb, 'trois secrets par site, une clé par site')
        valeurs = {v for _, _, v in secrets_}
        verifier(not any(v in texte for v in valeurs), 'aucun secret affiché')
        verifier(not any(v in json.dumps([a[1] for a in appels if a[0] == 'wrangler']) or
                         v in json.dumps([a[1:] for a in appels if a[0] == 'api']) for v in valeurs),
                 'aucun secret dans les arguments ni les appels à l’API')
        deploiements = [a[1][a[1].index('--project-name') + 1] for a in appels
                        if a[0] == 'wrangler' and a[1][:2] == ('pages', 'deploy')]
        verifier(len(deploiements) == nb and deploiements[-1] == 'hub-vibe-codage', 'le hub est déployé en dernier',
                 deploiements)
        for n in deploiements:
            i_patch = next(i for i, a in enumerate(appels) if a[:2] == ('api', 'PATCH') and a[2].endswith('/' + n))
            i_deploi = next(i for i, a in enumerate(appels) if a[0] == 'wrangler' and a[1][:2] == ('pages', 'deploy')
                            and n in a[1])
            verifier(i_patch < i_deploi and projets[n]['deployment_configs']['production']['fail_open'] is False,
                     f'{n} : fail_open désactivé avant le déploiement')
            verifier(pages[n]['hote'] == f'{n}-x1.pages.dev' and pages[n]['niveaux'] == ['admin', 'visiteur'],
                     f'{n} : adresse réelle et niveaux dans le serveur', pages[n]['hote'])
        liens = {c['id'][7:]: c.get('url') for c in pages['hub-vibe-codage']['contenus'] if c['type'] == 'projet'}
        verifier(all(liens[n] == f'https://{n}-x1.pages.dev' for n in deploiements if n != 'hub-vibe-codage'),
                 'hub : liens vers les adresses réelles', liens)
        schemas = [a[3]['sql'] for a in appels if a[0] == 'api' and a[2].endswith('/query')]
        verifier(len(schemas) == 1 and '--' not in schemas[0] and '/*' not in schemas[0] and 'essais_debut' in schemas[0],
                 'schéma appliqué une fois, sans commentaire')

        erreur, _ = lancer_deployer('manim', '--executer')
        verifier(erreur is None and json.loads((d / 'PRIVE.json').read_text())['cles_signature'] == cles,
                 'second déploiement : mêmes clés de signature', erreur)
        adresses = json.loads((d / 'adresses.json').read_text())
        del adresses['sites']['manim']
        (d / 'adresses.json').write_text(json.dumps(adresses))
        avant = len(appels)
        erreur, _ = lancer_deployer('manim', '--executer')
        verifier(erreur and 'existe déjà' in erreur and not any(a[0] == 'wrangler' for a in appels[avant:]),
                 'projet inconnu du même nom : rien n’est écrasé', erreur)
        projets['manim']['production_branch'] = 'principale'
        avant = len(appels)
        erreur, _ = lancer_deployer('manim', '--executer', '--reutiliser')
        branches = [a[1][a[1].index('--branch') + 1] for a in appels[avant:]
                    if a[0] == 'wrangler' and a[1][:2] == ('pages', 'deploy')]
        verifier(erreur is None and branches[0] == 'principale', '--reutiliser : branche de production du projet', branches)

        pannes.add('ouvert')
        erreur, texte = lancer_deployer('manim', '--executer')
        verifier('ÉCARTS' in texte and 'contrôle réussi' not in texte, 'contrôle en ligne : un contenu ouvert est signalé',
                 (erreur, texte[-300:]))
        pannes.clear()
        pannes.add('fail_open')
        for p in projets.values():
            p['deployment_configs']['production']['fail_open'] = True
        avant = len(appels)
        erreur, _ = lancer_deployer('manim', '--executer')
        verifier(erreur and 'fail_open' in erreur and not any(a[0] == 'wrangler' for a in appels[avant:]),
                 'fail_open impossible à désactiver : rien n’est publié', erreur)
    finally:
        for (module, attribut), valeur in vrais.items():
            setattr(module, attribut, valeur)


# ---------------------------------------------------------------- essais communs

def limites(travail, dossier, nom):
    titre(f'limitation des essais ({nom})')
    mots = mots_factices(nom)
    local.sql(travail, dossier, 'DELETE FROM essais')
    with Serveur(travail, dossier, mots) as s:
        statuts = [s.connexion('faux', ip='198.51.100.1')[0] for _ in range(5)]
        verifier(statuts == [401] * 5, '5 essais faux acceptés', statuts)
        statut, e, jeton = s.connexion(mots['MDP_ADMIN'], ip='198.51.100.1')
        verifier(statut == 429 and not jeton and int(e.get('retry-after', 0)) > 800,
                 '6e essai bloqué même avec le bon mot de passe', (statut, e.get('retry-after')))
        avant = local.sql(travail, dossier, 'SELECT cle, n, debut FROM essais ORDER BY cle')
        for mdp in ('faux', mots['MDP_ADMIN'], mots['MDP_FAMILLE']):
            verifier(s.connexion(mdp, ip='198.51.100.1')[0] == 429, 'adresse bloquée : bon ou faux, même réponse')
        verifier(s.connexion(mots['MDP_VISITEUR'], ip='198.51.100.1')[0] == 303,
                 'adresse bloquée : le mot de passe visiteur, public, entre toujours')
        verifier(local.sql(travail, dossier, 'SELECT cle, n, debut FROM essais ORDER BY cle') == avant,
                 'adresse bloquée : rien n’est écrit en base', avant)
        verifier(s.connexion(mots['MDP_ADMIN'], ip='198.51.100.2')[0] == 303, 'une autre adresse n’est pas bloquée')
        local.sql(travail, dossier, 'DELETE FROM essais')
        for i in range(8):
            verifier(s.connexion(mots['MDP_VISITEUR'], ip=f'198.51.101.{i}')[0] == 303, 'connexion visiteur')
        verifier(local.sql(travail, dossier, 'SELECT COUNT(*) AS n FROM essais')[0]['n'] == 0,
                 'les connexions visiteur n’écrivent rien en base')
        for i in range(8):
            verifier(s.connexion(mots['MDP_ADMIN'], ip='198.51.102.1')[0] == 303,
                     'les réussites de l’administrateur ne consomment pas d’essai')

        ip = '198.51.100.3'
        for _ in range(4):
            s.connexion('faux', ip=ip)
        verifier(s.connexion(mots['MDP_VISITEUR'], ip=ip)[0] == 303, 'visiteur après 4 échecs')
        verifier(s.connexion('faux', ip=ip)[0] == 401, '5e échec')
        verifier(s.connexion(mots['MDP_ADMIN'], ip=ip)[0] == 429,
                 'la réussite du visiteur n’a pas remis le compteur à zéro')

        ip = '198.51.100.4'
        for _ in range(12):
            verifier(s.connexion(mots['MDP_VISITEUR'], ip=ip)[0] == 303, 'les réussites ne consomment pas d’essai')

        with ThreadPoolExecutor(20) as g:
            statuts = list(g.map(lambda i: s.connexion('faux', ip='198.51.100.5')[0], range(40)))
        verifier(statuts.count(401) == 5 and statuts.count(429) == 35, 'essais simultanés : 5 seulement',
                 (statuts.count(401), statuts.count(429)))

        for i in range(5):
            s.connexion('faux', ip=f'2001:db8:1:2::{i + 1}')
        verifier(s.connexion(mots['MDP_ADMIN'], ip='2001:db8:1:2:ffff::9')[0] == 429, 'IPv6 : même préfixe /64 bloqué')
        verifier(s.connexion(mots['MDP_ADMIN'], ip='2001:0db8:0001:0002:0:0:0:7')[0] == 429,
                 'IPv6 : autre écriture du même préfixe bloquée')
        verifier(s.connexion(mots['MDP_ADMIN'], ip='2001:db8:1:3::1')[0] == 303, 'IPv6 : autre préfixe libre')

        local.sql(travail, dossier, 'DELETE FROM essais')
        with ThreadPoolExecutor(10) as g:
            statuts = list(g.map(lambda i: s.connexion('faux', ip=f'203.0.113.{i + 1}')[0], range(100)))
        verifier(statuts.count(401) == 40 and statuts.count(429) == 60, 'site : 40 essais par heure, pas plus',
                 (statuts.count(401), statuts.count(429)))
        statut, e, _ = s.connexion(mots['MDP_ADMIN'], ip='192.0.2.200')
        verifier(statut == 429, 'limite globale du site : même le bon mot de passe attend', statut)
        verifier(s.connexion(mots['MDP_VISITEUR'], ip='192.0.2.201')[0] == 303, 'site bloqué : le visiteur entre')
        lignes = local.sql(travail, dossier, 'SELECT COUNT(*) AS n FROM essais')[0]['n']
        verifier(lignes <= 62, 'peu de lignes écrites malgré 100 adresses', lignes)
        local.sql(travail, dossier, 'UPDATE essais SET debut = debut - 4000')
        verifier(s.connexion(mots['MDP_ADMIN'], ip='192.0.2.200')[0] == 303, 'la fenêtre passée, la connexion reprend')
        cles = local.sql(travail, dossier, 'SELECT cle FROM essais')
        verifier(all(mots['MDP_ADMIN'] not in l['cle'] for l in cles), 'aucun mot de passe en base')
    local.sql(travail, dossier, 'DELETE FROM essais')


def mauvaise_configuration(travail, dossier, nom):
    titre(f'secrets manquants ou dangereux ({nom})')
    mots = mots_factices(nom)
    cas = {
        'sans clé de signature': (mots, None),
        'clé trop courte': (mots, 'courte'),
        'sans mot de passe administrateur': ({k: v for k, v in mots.items() if k != 'MDP_ADMIN'}, CLE_TEST),
        'mot de passe administrateur trop court': (mots | {'MDP_ADMIN': 'abc'}, CLE_TEST),
        'visiteur identique à l’administrateur': (mots | {'MDP_VISITEUR': mots['MDP_ADMIN']}, CLE_TEST),
        'aucun secret (déploiement de prévisualisation)': ({}, None),
    }
    for quoi, (valeurs, cle) in cas.items():
        with Serveur(travail, dossier, valeurs, cle=cle) as s:
            for chemin in ('/', '/c/index.html', '/reglages'):
                verifier(s.requete('GET', chemin)[0] == 503, f'{quoi} : {chemin} fermé')
            for mdp in ('undefined', '', mots['MDP_VISITEUR'], mots['MDP_ADMIN']):
                statut, _, jeton = s.connexion(mdp)
                verifier(statut == 503 and not jeton, f'{quoi} : aucune connexion', statut)


def changements(travail, sites, lus):
    titre('changement de mot de passe, niveau retiré, cookie d’un autre site, base commune')
    a, b = 'manim', 'concours-general-maths'
    mots = mots_factices(a)
    local.sql(travail, sites[a], 'DELETE FROM essais')
    local.sql(travail, sites[a], 'DELETE FROM reglages')
    with Serveur(travail, sites[a], mots) as s:
        for niveau, jours in (('admin', 7), ('visiteur', 30), ('famille', 30)):
            _, e, _ = s.connexion(mots[f'MDP_{niveau.upper()}'])
            verifier(f'Max-Age={jours * 86400};' in e.get('set-cookie', ''), f'session {niveau} de {jours} jours', e)
        _, _, admin_a = s.connexion(mots['MDP_ADMIN'])
        _, _, famille_a = s.connexion(mots['MDP_FAMILLE'])
        _, _, visiteur_a = s.connexion(mots['MDP_VISITEUR'])
        s.formulaire('/reglages', {'v|visiteur|presentation': 'on'}, cookie=admin_a)
    with Serveur(travail, sites[b], mots) as s:  # mêmes mots de passe et même clé : seul le nom du site diffère
        verifier(s.requete('GET', '/reglages', cookie=admin_a)[0] == 303, 'cookie d’un site refusé sur un autre')
        _, _, admin_b = s.connexion(mots['MDP_ADMIN'])
        _, _, corps = s.requete('GET', '/reglages', cookie=admin_b)
        defaut = {champ(n, c) for n in ('visiteur', 'famille') for c in lus[b]['contenus']
                  if c['defaut'].get(n, c['defaut']['visiteur'])}
        verifier(cases_cochees(corps) == defaut, 'les réglages d’un site ne touchent pas un autre')
        s.formulaire('/reglages', {}, cookie=admin_b)
    lignes = local.sql(travail, sites[b], 'SELECT site, COUNT(*) AS n FROM reglages GROUP BY site')
    verifier({l['site'] for l in lignes} == {a, b}, 'une seule base pour les deux sites', lignes)
    nouveaux = mots | {'MDP_ADMIN': 'admin-change-factice'}
    del nouveaux['MDP_FAMILLE']
    with Serveur(travail, sites[a], nouveaux) as s:
        verifier(s.requete('GET', '/reglages', cookie=admin_a)[0] == 303, 'mot de passe changé : session fermée')
        verifier(s.requete('GET', '/', cookie=famille_a)[2].count(b'name="mdp"') == 1, 'niveau retiré : session fermée')
        _, _, corps = s.requete('GET', '/', cookie=visiteur_a)
        verifier(blocs_affiches(corps) == {'presentation'}, 'réglage conservé d’une version à l’autre',
                 blocs_affiches(corps))
    local.sql(travail, sites[a], 'DELETE FROM reglages')


def classement_avec_donnees(travail, noms):
    titre('classement construit avec les données (--donnees-personnelles)')
    nom = 'classement-courses'
    sites = construire.construire([nom], travail / 'avec-donnees', True, adresses={}, niveaux=list(NIVEAUX))
    site = lire_site(sites[nom])
    mots = mots_factices(nom)
    local.sql(travail, sites[nom], 'DELETE FROM essais')
    local.sql(travail, sites[nom], f"DELETE FROM reglages WHERE site='{nom}'")
    projet = construire.PROJETS / 'Classement_Courses'
    reel = (projet / 'data' / 'CrossAcadLyon.js').read_bytes()
    vide = (HUB / 'vides' / 'classement' / 'courses.js').read_bytes()
    with Serveur(travail, sites[nom], mots) as s:
        _, _, admin = s.connexion(mots['MDP_ADMIN'])
        _, _, visiteur = s.connexion(mots['MDP_VISITEUR'])
        verifier(s.requete('GET', '/c/data/courses.js', cookie=admin)[2] == (projet / 'data' / 'courses.js').read_bytes(),
                 'admin : vraie liste des courses')
        verifier(s.requete('GET', '/c/data/CrossAcadLyon.js', cookie=admin)[2] == reel, 'admin : résultats réels')
        verifier(s.requete('GET', '/c/data/courses.js', cookie=visiteur)[2] == vide, 'visiteur : liste vide')
        verifier(s.requete('GET', '/c/data/CrossAcadLyon.js', cookie=visiteur)[0] == 404, 'visiteur : résultats fermés')
        verifier(s.requete('GET', '/c/exploitation/exemples/sample.js', cookie=visiteur)[2] ==
                 (HUB / 'vides' / 'classement' / 'sample.js').read_bytes(), 'visiteur : exemple vide')
        _, _, famille = s.connexion(mots['MDP_FAMILLE'])
        personnel(s, site, {'visiteur': visiteur, 'famille': famille}, noms, fichiers_sensibles())
        coches = {champ('visiteur', c): 'on' for c in site['contenus']}
        s.formulaire('/reglages', coches, cookie=admin)
        verifier(s.requete('GET', '/c/data/CrossAcadLyon.js', cookie=visiteur)[2] == reel,
                 'donné par l’administrateur : le visiteur reçoit les résultats')
        s.formulaire('/reglages', {'defaut': '1'}, cookie=admin)
        verifier(s.requete('GET', '/c/data/CrossAcadLyon.js', cookie=visiteur)[0] == 404, 'puis refermé')


def construction(sites, travail, noms):
    titre('contenu des sites construits')
    manifestes = {p.stem: construire.lire_json(p) for p in (HUB / 'manifestes').glob('*.json')}
    manifestes['essai-traduit'] = construire.lire_json(local.TRADUIT)
    modeles = construire.lire_json(HUB / 'PRIVE.json', {}).get('formats', {})
    sensibles = fichiers_sensibles()
    for nom, dossier in sites.items():
        site = lire_site(dossier)
        deployes = [p for p in (dossier / 'public').rglob('*') if p.is_file()]
        verifier(all(re.fullmatch(r'_worker\.js|f/[0-9a-f]{32}', p.relative_to(dossier / 'public').as_posix())
                     for p in deployes), f'{nom} : rien d’autre que le serveur et des fichiers à nom aléatoire')
        verifier(max(p.stat().st_size for p in deployes) <= construire.TAILLE_MAX, f'{nom} : 25 Mo par fichier')
        tout = b''.join(p.read_bytes() for p in deployes)
        verifier(b'<trkpt' not in tout and b'<gpx ' not in tout, f'{nom} : aucune trace GPS')
        for niveau, modele in modeles.items():
            verifier(modele.replace('{nom}', '').encode() not in tout and
                     all(m.encode() not in tout for m in (construire.mots_de_passe(nom) or {}).values()),
                     f'{nom} : aucun mot de passe ni format {niveau} dans les fichiers')
        verifier('_routes.json' not in {p.name for p in deployes}, f'{nom} : pas de route qui contourne le serveur')
        for c in site['contenus']:
            if c.get('sensible'):
                verifier(not c['defaut']['visiteur'], f'{nom}/{c["id"]} : sensible donc fermé par défaut')
            if nom in manifestes:
                m = next(x for x in manifestes[nom]['contenus'] if x['id'] == c['id'])
                verifier(c['defaut']['visiteur'] == m.get('visiteur', False), f'{nom}/{c["id"]} : défaut du manifeste')
        resultats = sources_du_classement()
        verifier(not any(v['e'] in resultats for l in site['fichiers'].values() for v in l)
                 and 'donnees' not in {c['id'] for c in site['contenus']}, f'{nom} : pas de résultats sans l’option')
        # Même fermé par défaut, un contenu non « sensible » peut être ouvert par l'administrateur : aucun nom.
        non_sensibles = {c['id'] for c in site['contenus'] if not c.get('sensible')}
        for logique, versions in site['fichiers'].items():
            for v in versions:
                if v['c'] in non_sensibles and not v['t'].startswith(('image/', 'video/')):
                    octets = (dossier / 'public' / 'f' / v['a']).read_bytes()
                    verifier(not nom_trouve(octets.decode('utf-8', 'ignore').lower(), noms, texte_pur(octets)),
                             f'{nom} : aucun nom dans {logique}, contenu non sensible')
        verifier(site['hote'] == '' and set(site['niveaux']) == set(NIVEAUX), f'{nom} : adresse et niveaux', site['hote'])
    hub = lire_site(sites['hub-vibe-codage'])
    liens = {c['id']: c.get('url') for c in hub['contenus'] if c['type'] == 'projet'}
    verifier({i for i, u in liens.items() if u} == {f'projet-{n}' for n in construire.lire_json(HUB / 'sites.json')['existants']},
             'hub : aucun lien vers un site pas encore en ligne', liens)


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--dossier')
    args = a.parse_args()
    travail = Path(args.dossier or tempfile.mkdtemp(prefix='essai-hub-'))
    travail.mkdir(parents=True, exist_ok=True)
    if (travail / 'd1').exists():
        shutil.rmtree(travail / 'd1')
    try:
        titre('construction et base D1 locale')
        sites = local.preparer(travail, niveaux=list(NIVEAUX))
        lus = {n: lire_site(d) for n, d in sites.items()}
        noms, sensibles = noms_du_classement(), fichiers_sensibles()
        verifier(len(noms[0]) > 1000, 'liste des noms à surveiller', len(noms[0]))
        construction(sites, travail, noms)
        refus_de_construction(travail)
        deploiement_simule(travail)
        for nom, dossier in sites.items():
            titre(nom)
            mots = mots_factices(nom)
            local.sql(travail, dossier, 'DELETE FROM essais')
            with Serveur(travail, dossier, mots) as s:
                sans_session(s, lus[nom], dossier)
                cookies = connexions(s, lus[nom], mots)
                matrice(s, lus[nom], cookies)
                personnel(s, lus[nom], cookies, noms, sensibles)
                contournements(s, lus[nom], cookies)
                cookies_falsifies(s, lus[nom], mots, cookies)
                plages(s, lus[nom], cookies)
                reglages(s, lus[nom], cookies, travail, dossier)
            journal = (dossier / 'wrangler.log').read_text(encoding='utf-8', errors='replace')
            erreurs = [l for l in journal.splitlines()
                       if re.search(r'Uncaught|TypeError|ReferenceError|RangeError|SyntaxError|D1_ERROR|\bError:', l)
                       and not re.search(r'ENOSPC|inotify|watch', l, re.I)]
            verifier(not erreurs, f'{nom} : aucune erreur dans le journal du serveur', erreurs[:5])
        limites(travail, sites['manim'], 'manim')
        mauvaise_configuration(travail, sites['manim'], 'manim')
        changements(travail, sites, lus)
        classement_avec_donnees(travail, noms)
        adresse_et_niveaux(travail)
        visiteur_retire(travail)
        verifier(not Serveur.erreurs, 'aucune réponse 500 dans tous les essais', Serveur.erreurs[:5])
    finally:
        if not args.dossier:
            shutil.rmtree(travail, ignore_errors=True)
    print(f'\n{reussis} réussis, {len(echecs)} échecs')
    for e in echecs[:60]:
        print('  - ' + e)
    sys.exit(1 if echecs else 0)


if __name__ == '__main__':
    main()
