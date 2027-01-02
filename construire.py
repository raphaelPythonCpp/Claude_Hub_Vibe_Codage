#!/usr/bin/env python3
"""Assemble les sites à partir des projets, sans rien modifier dans les projets. Ne met rien en ligne.

Usage : python3 construire.py [site ...] [--sortie DOSSIER] [--donnees-personnelles]

Sans nom de site : tous, hub compris. Pour chaque site, DOSSIER/<site>/ (défaut : construction/) reçoit
public/ (à déployer : _worker.js et les fichiers sous un nom aléatoire), wrangler.toml et contenus.txt.
La construction échoue si un fichier interdit, un secret ou une donnée personnelle visible par défaut s'y glisse.
"""
import argparse
import base64
import fnmatch
import hashlib
import html.parser
import json
import posixpath
import re
import secrets
import shutil
import sys
import unicodedata
import urllib.parse
from pathlib import Path

ICI = Path(__file__).resolve().parent
PROJETS = ICI.parent  # Vibe Codage
PRIVE = ICI / 'PRIVE.json'
TAILLE_MAX = 25 * 1024 * 1024  # limite Cloudflare Pages par fichier
FICHIERS_MAX = 20000
ID_LOCAL = '00000000-0000-0000-0000-000000000000'

# Jamais dans un site, à aucun niveau, quel que soit le manifeste.
INTERDITS = [
    '*.gpx', '*.fit', '*.tcx', '*.kml', '*.p12', '*.keystore', '*.jks', '*.pem', '*.key', '.env*', '.dev.vars',
    'prive*', '*_prive*', 'acces*', 'secrets*', '.secrets*', '*-cle.txt', 'mot-de-passe*', 'mots_de_passe*', 'memo_*',
    'config-cloudflare*', 'claude.md', 'modifications.txt', 'prompt.txt', '*_raw.json', '*_selectionne.json',
    'records.txt', 'profil_et_objectifs.md', 'emploie_du_temps.txt',
]
DOSSIERS_INTERDITS = ['strava-gpx_*', 'prive', '.git', 'node_modules', '_avant_hub', 'resultats', 'traces-exportees',
                      'sauvegardes']
TRACES_GPS = [b'<trkpt', b'<gpx ', b'<gpx>', b'<TrainingCenterDatabase', b'"latlng"']
NOMS_PERSONNELS = re.compile(r'(?!)')  # à remplacer par les noms à ne jamais publier
SECRETS_CONNUS = re.compile(rb'ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|CLOUDFLARE_API_TOKEN\s*=\s*\S{20,}')

MIMES = {
    'html': 'text/html; charset=utf-8', 'css': 'text/css; charset=utf-8', 'js': 'text/javascript; charset=utf-8',
    'mjs': 'text/javascript; charset=utf-8', 'json': 'application/json; charset=utf-8', 'png': 'image/png',
    'jpg': 'image/jpeg', 'jpeg': 'image/jpeg', 'gif': 'image/gif', 'svg': 'image/svg+xml', 'webp': 'image/webp',
    'avif': 'image/avif', 'ico': 'image/x-icon', 'woff2': 'font/woff2', 'woff': 'font/woff', 'ttf': 'font/ttf',
    'pdf': 'application/pdf', 'mp4': 'video/mp4', 'webm': 'video/webm', 'mp3': 'audio/mpeg', 'wav': 'audio/wav',
    'txt': 'text/plain; charset=utf-8', 'tex': 'text/plain; charset=utf-8', 'py': 'text/plain; charset=utf-8',
    'md': 'text/plain; charset=utf-8', 'ps1': 'text/plain; charset=utf-8', 'zip': 'application/zip',
    'apk': 'application/vnd.android.package-archive',
}


class Erreur(Exception):
    pass


def lire_json(chemin, defaut=None):
    if not chemin.exists() and defaut is not None:
        return defaut
    with open(chemin, encoding='utf-8') as f:
        return json.load(f)


def nom_compact(nom):
    """Nom du site tel qu'il apparaît dans les mots de passe : sans majuscule, espace ni tiret."""
    return re.sub(r'[^a-z0-9]', '', nom.lower())


def mots_de_passe(nom):
    """{niveau: mot de passe} d'un site d'après PRIVE.json, ou None s'il n'existe pas."""
    if not PRIVE.exists():
        return None
    prive = lire_json(PRIVE)
    modeles = {**prive.get('formats', {}), **prive.get('sites', {}).get(nom, {})}
    return {niveau: m.replace('{nom}', nom_compact(nom)) for niveau, m in modeles.items() if m}


# ---------- noms de personnes présents dans les données d'un projet ----------

def normaliser(texte):
    texte = texte.casefold()
    return texte if texte.isascii() else re.sub(r'[\u0300-\u036f]', '', unicodedata.normalize('NFD', texte))


def mots(texte):
    return re.findall(r'[^\W_]+', normaliser(texte))


class NomsProteges:
    """Noms tirés des données (« noms_proteges » d'un manifeste) : personnes, équipes, établissements, communes.
    Aucun ne doit figurer dans un contenu qui n'est pas marqué « sensible », dans aucun site."""

    def __init__(self):
        self.valeurs = set()  # chaque valeur d'un champ « nom » (personnes et équipes)
        self.suites = {}  # premier mot -> suites de mots cherchées dans tout texte

    def ajouter(self, suite):
        if len(suite) >= 2 or (suite and len(suite[0]) >= 4):
            self.suites.setdefault(suite[0], set()).add(tuple(suite))

    def lire(self, fichier):
        texte = fichier.read_text(encoding='utf-8', errors='replace')
        self.valeurs.update(' '.join(mots(n)) for n in re.findall(r'"nom"\s*:\s*"([^"]+)"', texte))
        for nom, prenom in re.findall(r'"nom"\s*:\s*"([^"]+)"\s*,\s*"prenom"\s*:\s*"([^"]+)"', texte):
            self.ajouter(mots(prenom) + mots(nom))
            self.ajouter(mots(nom) + mots(prenom))
        # Établissements, communes et noms d'équipes (les « nom » qu'aucun prénom ne suit) : en texte libre aussi.
        for lieu in re.findall(r'"(?:ecole|commune)"\s*:\s*"([^"]+)"', texte) + \
                re.findall(r'"nom"\s*:\s*"([^"]+)"(?!\s*,\s*"prenom")', texte):
            self.ajouter(mots(lieu))

    def present(self, texte, mots_seuls=True):
        """« mots_seuls » à faux pour un fichier qui n'est pas du texte : un mot isolé peut y sortir du hasard."""
        if not (self.valeurs or self.suites):
            return False
        texte = normaliser(texte)
        # Un champ « nom » écrit dans un exemple (commentaire, consigne) : un nom de famille seul suffit.
        for _, valeur in re.findall(r'(?<![a-z])nom\\?["\']?\s*:\s*\\?(["\'])((?:(?!\1)[^\\\n]){2,80})', texte):
            if ' '.join(mots(valeur)) in self.valeurs:
                return True
        jetons = re.findall(r'[^\W_]+', texte)
        for i, jeton in enumerate(jetons):
            for suite in self.suites.get(jeton, ()):
                if (mots_seuls or len(suite) > 1) and tuple(jetons[i:i + len(suite)]) == suite:
                    return True
        return False


def noms_proteges(manifestes):
    noms = NomsProteges()
    for m in manifestes.values():
        for motif in m.get('noms_proteges', []):
            trouves = sorted((PROJETS / m['source']).glob(motif))
            if not trouves:
                raise Erreur(f'{m["nom"]} : aucun fichier pour « noms_proteges » : {motif}')
            for fichier in trouves:
                noms.lire(fichier)
    return noms


# ---------- manifeste du hub ----------

def ordre(config):
    """Sites du hub, dans l'ordre des catégories."""
    return [nom for noms in config['categories'].values() for nom in noms]

def manifeste_hub(config, manifestes, adresses):
    """Le hub est déduit de la liste des projets : une carte et un aperçu chacun. Un projet sans site est dans
    « existants », avec le lien de son dépôt GitHub et une image prise sur GitHub."""
    contenus = []
    for categorie, nom in ((c, n) for c, noms in config['categories'].items() for n in noms):
        if nom in manifestes:
            m = manifestes[nom]
            url = adresses.get(nom)  # pas de lien tant que le site n'est pas en ligne : l'adresse peut être à un autre
        else:
            m = config['existants'][nom]
            url = adresses.get(nom) or m['url']
        apercu = m['apercu']
        contenus.append({'id': f'projet-{nom}', 'titre': m['titre'], 'type': 'projet', 'visiteur': True,
                         'categorie': categorie, 'paragraphes': [m['resume']], 'url': url, 'texte': 'Ouvrir le site',
                         'apercu': f'apercu-{nom}'})
        contenu = {'id': f'apercu-{nom}', 'titre': f'Aperçu : {m["titre"]}', 'type': 'apercu',
                   'visiteur': apercu.get('visiteur', False), 'requiert': f'projet-{nom}',
                   'fichiers': [{'de': '@' + apercu['image'], 'vers': f'apercus/{nom}.png'}]}
        if apercu.get('sensible'):
            contenu['sensible'] = apercu['sensible']
        contenus.append(contenu)
    return {'nom': config['hub']['nom'], 'titre': config['hub']['titre'], 'source': '.', 'contenus': contenus,
            'hub': True, 'depot': config['hub'].get('depot', '')}


# ---------- assemblage d'un site ----------

def en_hauteur(chemin):
    """Image PNG plus haute que large (capture de téléphone) : la page la montre plus étroite."""
    with open(chemin, 'rb') as f:
        tete = f.read(24)
    return tete.startswith(b'\x89PNG') and int.from_bytes(tete[20:24], 'big') > int.from_bytes(tete[16:20], 'big')


def gabarits():
    """Pages de gabarits/. « <!-- commun --> » y est remplacé par commun.html (style et thème), polices comprises."""
    dossier = ICI / 'gabarits'
    commun = re.sub(r'url\((polices/[\w.-]+)\)', lambda m: 'url(data:font/woff2;base64,' +
                    base64.b64encode((dossier / m[1]).read_bytes()).decode() + ')',
                    (dossier / 'commun.html').read_text(encoding='utf-8'))
    choix = (dossier / 'choix.html').read_text(encoding='utf-8')  # menus de la langue et du thème
    return {p.stem: p.read_text(encoding='utf-8').replace('<!-- commun -->', commun).replace('<!-- choix -->', choix)
            for p in sorted(dossier.glob('*.html')) if p.stem not in ('commun', 'choix')}


def verifier_chemin(relatif):
    parties = [p.lower() for p in relatif.parts]
    for dossier in parties[:-1]:
        if any(fnmatch.fnmatch(dossier, m) for m in DOSSIERS_INTERDITS):
            raise Erreur(f'dossier interdit : {relatif}')
    if any(fnmatch.fnmatch(parties[-1], m) for m in INTERDITS):
        raise Erreur(f'fichier interdit : {relatif}')


def contenu_de(chemin, regles):
    """Octets publiés d'un fichier. « remplacer » : [[motif, texte], …] retire des exemples personnels sans toucher au
    projet ; chaque règle doit trouver quelque chose, sinon le fichier a changé et la construction s'arrête."""
    donnees = chemin.read_bytes()
    if regles:
        texte = donnees.decode('utf-8')
        for motif, par in regles:
            texte, n = re.subn(motif, par, texte)
            if not n:
                raise Erreur(f'{chemin.name} : la règle « remplacer » {motif} ne trouve plus rien : revoir le fichier')
        donnees = texte.encode('utf-8')
    return donnees


def fichiers_de(spec, source):
    """[(chemin réel, chemin sur le site, nom affiché, repli, règles)] pour une entrée « fichiers » du manifeste."""
    if isinstance(spec, str):
        spec = {'de': spec}
    de = spec['de']
    base = ICI if de.startswith('@') else source
    motif = de.lstrip('@')
    trouves = sorted(p for p in base.glob(motif) if p.is_file())
    if not trouves:
        raise Erreur(f'aucun fichier pour « {de} » dans {base}')
    vers = spec.get('vers')
    if vers and not vers.endswith('/') and len(trouves) > 1:
        raise Erreur(f'« {de} » désigne plusieurs fichiers : « vers » doit finir par /')
    sortie = []
    for p in trouves:
        relatif = p.relative_to(base)
        verifier_chemin(relatif)
        if p.is_symlink() or not p.resolve().is_relative_to(base.resolve()):
            raise Erreur(f'fichier hors du projet : {relatif}')
        logique = vers + p.name if vers and vers.endswith('/') else vers or relatif.as_posix()
        if re.search(r'[\\%#?\x00-\x1f]', logique) or any(s in ('', '.', '..') for s in logique.split('/')):
            raise Erreur(f'chemin refusé sur le site : {logique}')
        regles = tuple(tuple(r) for r in spec.get('remplacer', []))
        sortie.append((p, logique, spec.get('nom', p.name), bool(spec.get('repli')), regles))
    return sortie


class Liens(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.liens = []

    def handle_starttag(self, tag, attrs):
        for nom, valeur in attrs:
            if nom in ('href', 'src', 'poster') and valeur:
                self.liens.append(valeur.strip())


def liens_casses(fichiers):
    """Liens relatifs des pages HTML hébergées qui ne mènent à aucun fichier du site."""
    casses = []
    for logique, versions in fichiers.items():
        for v in versions:
            if not v['source'].suffix.lower() == '.html':
                continue
            analyseur = Liens()
            analyseur.feed(v['source'].read_text(encoding='utf-8', errors='replace'))
            for lien in analyseur.liens:
                if re.match(r'[a-z][a-z0-9+.-]*:|//|#', lien, re.I):
                    continue
                cible = urllib.parse.unquote(urllib.parse.urlsplit(lien).path)
                if not cible:
                    continue
                if cible.startswith('/'):
                    casses.append(f'{logique} : lien absolu {lien}')
                    continue
                chemin = posixpath.normpath(posixpath.join(posixpath.dirname(logique), cible))
                if chemin not in fichiers and posixpath.join(chemin, 'index.html') not in fichiers:
                    casses.append(f'{logique} : {lien}')
    return sorted(set(casses))


def verifier_contenu(manifeste, c, ids):
    if not re.fullmatch(r'[a-z0-9-]+', c.get('id', '')):
        raise Erreur(f'identifiant de contenu invalide : {c.get("id")!r}')
    if c['id'] in ids:
        raise Erreur(f'identifiant en double : {c["id"]}')
    ids.add(c['id'])
    if c.get('type') not in ('texte', 'captures', 'video', 'page', 'fichiers', 'lien', 'donnees', 'projet', 'apercu'):
        raise Erreur(f'type inconnu : {c.get("type")}')
    niveaux = c.get('niveaux', {})
    if any(not re.fullmatch(r'[a-z0-9]+', n) or n == 'admin' for n in niveaux):
        raise Erreur(f'{manifeste["nom"]}/{c["id"]} : « niveaux » invalide')
    if c.get('sensible') and (c.get('visiteur') or any(niveaux.values())):
        raise Erreur(f'{manifeste["nom"]}/{c["id"]} : un contenu « sensible » ne peut pas être visible par défaut')


def verifier_traductions(manifeste, c, elements):
    """Un site traduit (« traductions » du manifeste) l'est en entier : un texte oublié arrête la construction."""
    for langue, site in manifeste.get('traductions', {}).items():
        texte = c.get(langue, {})
        voulus = {cle: c[cle] for cle in ('titre', 'section', 'paragraphes', 'texte', 'etapes') if c.get(cle)}
        if elements:
            voulus['noms'] = [e['nom'] for e in elements]
        manquants = [cle for cle, v in voulus.items() if not texte.get(cle) or
                     isinstance(v, list) and len(texte[cle]) != len(v)]
        manquants += [cle for cle in ('mention', 'mention_detail') if manifeste.get(cle) and not site.get(cle)]
        if manquants:
            raise Erreur(f'{manifeste["nom"]}/{c["id"]} : traduction « {langue} » incomplète : {", ".join(manquants)}')


def construire_site(manifeste, sortie, config, adresses, noms, donnees_personnelles=False, niveaux=None):
    nom = manifeste['nom']
    source = PROJETS / manifeste['source'] if manifeste['source'] != '.' else ICI
    fichiers, contenus, ids, origines = {}, [], set(), {}

    for c in manifeste['contenus']:
        verifier_contenu(manifeste, c, ids)
        if c.get('option') == 'donnees-personnelles' and not donnees_personnelles:
            continue
        defaut = {'visiteur': bool(c.get('visiteur')), **c.get('niveaux', {})}
        sortie_c = {'id': c['id'], 'titre': c['titre'], 'type': c['type'], 'defaut': defaut}
        for cle in ('sensible', 'paragraphes', 'url', 'texte', 'etapes', 'secondaire', 'haut', 'section', 'boucle', 'apercu', 'requiert',
                    'categorie'):
            if c.get(cle):
                sortie_c[cle] = c[cle]
        for langue in manifeste.get('traductions', {}):
            sortie_c[langue] = c.get(langue, {})
        elements, propres = [], set()
        for spec in c.get('fichiers', []):
            for chemin, logique, affiche, repli, regles in fichiers_de(spec, source):
                if logique in propres:
                    raise Erreur(f'{nom}/{c["id"]} : deux fichiers pour {logique}')
                propres.add(logique)
                fichiers.setdefault(logique, []).append(
                    {'c': c['id'], 'source': chemin, 'repli': repli, 'telecharger': bool(c.get('telecharger')),
                     'regles': regles})
                if c['type'] in ('captures', 'video', 'fichiers', 'apercu') and \
                        fnmatch.fnmatch(logique, c.get('lister', '*')):
                    elements.append({'chemin': logique, 'nom': affiche})
                    if c['type'] == 'captures' and en_hauteur(chemin):
                        elements[-1]['portrait'] = True
        if c['type'] == 'page':
            for e in c['entrees']:
                if e['chemin'] not in propres:
                    raise Erreur(f'{nom}/{c["id"]} : entrée absente des fichiers : {e["chemin"]}')
                elements.append(e)
        if elements:
            sortie_c['elements'] = elements
        verifier_traductions(manifeste, c, elements)
        contenus.append(sortie_c)

    ids_presents = {c['id'] for c in contenus}
    for c in contenus:
        for cle in ('requiert', 'apercu'):
            if c.get(cle) and c[cle] not in ids_presents:
                raise Erreur(f'{nom}/{c["id"]} : « {cle} » désigne un contenu absent : {c[cle]}')

    casses = liens_casses(fichiers)
    if casses:
        raise Erreur(f'{nom} : liens cassés\n  ' + '\n  '.join(casses[:30]))

    absentes = [p for p in manifeste.get('direct', []) if p not in fichiers]
    if absentes:
        raise Erreur(f'{nom} : « direct » désigne une page absente : {", ".join(absentes)}')

    icone = ''  # PNG intégré aux pages : visible aussi à la connexion, sans ouvrir de fichier sans session
    if manifeste.get('icone'):
        png = fichiers_de(manifeste['icone'], source)[0][0].read_bytes()
        icone = 'data:image/png;base64,' + base64.b64encode(png).decode()

    dossier = sortie / nom
    public = dossier / 'public'
    if public.exists():
        shutil.rmtree(public)
    (public / 'f').mkdir(parents=True)

    liste = {}
    visibles_defaut = {c['id'] for c in contenus if any(c['defaut'].values())}
    sensibles = {c['id'] for c in contenus if c.get('sensible')}
    verifies = set()
    for logique, versions in sorted(fichiers.items()):
        liste[logique] = []
        for v in sorted(versions, key=lambda v: v['repli']):
            chemin = v['source']
            cle = (chemin, v['regles'])
            if cle not in origines:
                donnees = contenu_de(chemin, v['regles'])
                if len(donnees) > TAILLE_MAX:
                    raise Erreur(f'{nom} : {logique} dépasse 25 Mo')
                if any(t in donnees for t in TRACES_GPS):
                    raise Erreur(f'{nom} : {logique} contient une trace GPS')
                if SECRETS_CONNUS.search(donnees):
                    raise Erreur(f'{nom} : {logique} contient un jeton')
                alea = secrets.token_hex(16)
                (public / 'f' / alea).write_bytes(donnees)
                origines[cle] = (alea, hashlib.sha256(donnees).hexdigest()[:24], len(donnees), donnees)
            alea, empreinte, taille, donnees = origines[cle]
            texte_visible = donnees.decode('utf-8', 'ignore')
            for m in (manifeste.get('mention'), manifeste.get('mention_detail')):  # seule exception : la mention IA
                texte_visible = texte_visible.replace(m, '') if m else texte_visible
            if v['c'] in visibles_defaut and NOMS_PERSONNELS.search(texte_visible):
                raise Erreur(f'{nom} : {logique} (visible par le visiteur) contient un nom de personne')
            if v['c'] not in sensibles and cle not in verifies:
                try:
                    texte, est_texte = donnees.decode('utf-8'), True
                except UnicodeDecodeError:  # image, vidéo, PDF
                    texte, est_texte = donnees.decode('utf-8', 'ignore'), False
                for m in (manifeste.get('mention'), manifeste.get('mention_detail')):
                    texte = texte.replace(m, '') if m else texte
                if noms.present(texte, est_texte):
                    raise Erreur(f'{nom} : {logique} contient un nom tiré des données : le retirer (« remplacer ») '
                                 'ou marquer le contenu « sensible »')
                verifies.add(cle)
            extension = logique.rsplit('.', 1)[-1].lower()
            entree = {'c': v['c'], 'a': alea, 't': MIMES.get(extension, 'application/octet-stream'),
                      'e': empreinte, 'n': taille}
            if v['telecharger']:
                entree['d'] = logique.rsplit('/', 1)[-1]
            liste[logique].append(entree)

    for c in contenus:
        textes = ' '.join([c['titre'], *c.get('paragraphes', []), c.get('texte', ''), *c.get('etapes', []),
                           *(e['nom'] for e in c.get('elements', []))])
        for langue in manifeste.get('traductions', {}):
            textes += ' ' + ' '.join(t for v in c[langue].values() for t in ([v] if isinstance(v, str) else v))
        if c['id'] not in sensibles and noms.present(textes):
            raise Erreur(f'{nom}/{c["id"]} : un texte contient un nom tiré des données')
        if c['id'] in visibles_defaut and NOMS_PERSONNELS.search(textes):
            raise Erreur(f'{nom}/{c["id"]} : un texte visible par le visiteur contient un nom de personne')

    # Niveaux acceptés par le serveur et adresse de production (vide tant que le site n'a jamais été déployé).
    declares = mots_de_passe(nom)  # un niveau vidé dans PRIVE.json (visiteur compris) n'est plus accepté
    niveaux = niveaux or (sorted(set(declares) | {'admin'}) if declares is not None else ['admin', 'visiteur'])
    hote = urllib.parse.urlsplit(adresses.get(nom) or '').hostname or ''
    site = {'nom': nom, 'titre': manifeste['titre'], 'hote': hote, 'niveaux': niveaux, 'contenus': contenus,
            'fichiers': liste, 'hub': manifeste.get('hub', False), 'depot': manifeste.get('depot', ''),
            'mention': manifeste.get('mention', ''),
            'mention_detail': manifeste.get('mention_detail', ''), 'icone': icone,
            'traductions': manifeste.get('traductions', {}), 'direct': manifeste.get('direct', [])}
    serveur = (ICI / 'serveur' / 'worker.js').read_text(encoding='utf-8')
    (public / '_worker.js').write_text(
        f'const SITE = {json.dumps(site, ensure_ascii=False)};\n'
        f'const GABARITS = {json.dumps(gabarits(), ensure_ascii=False)};\n{serveur}', encoding='utf-8')

    (dossier / 'wrangler.toml').write_text(
        f'name = "{nom}"\npages_build_output_dir = "public"\ncompatibility_date = "{config["date_compatibilite"]}"\n\n'
        f'[[d1_databases]]\nbinding = "DB"\ndatabase_name = "{config["base"]}"\n'
        f'database_id = "{adresses.get("base_id") or ID_LOCAL}"\n', encoding='utf-8')

    lignes = [f'{nom} : {manifeste["titre"]}', '']
    for c in contenus:
        vu = 'visiteur' if c['defaut']['visiteur'] else 'admin seul'
        lignes.append(f'[{c["id"]}] {c["titre"]} ({c["type"]}, {vu}' +
                      (f', données personnelles : {c["sensible"]}' if c.get('sensible') else '') + ')')
        lignes += [f'    {logique}' for logique, v in liste.items() if any(e['c'] == c['id'] for e in v)]
    (dossier / 'contenus.txt').write_text('\n'.join(lignes) + '\n', encoding='utf-8')

    deployes = [p for p in public.rglob('*') if p.is_file()]
    if len(deployes) > FICHIERS_MAX:
        raise Erreur(f'{nom} : plus de {FICHIERS_MAX} fichiers')
    verifier_secrets(nom, deployes, manifestes_noms(config))
    total = sum(p.stat().st_size for p in deployes)
    print(f'{nom:28s} {len(contenus):2d} contenus, {len(deployes):3d} fichiers, {total / 1048576:6.1f} Mo')
    return dossier


def manifestes_noms(config):
    return [config['hub']['nom'], *ordre(config)]


def verifier_secrets(nom, deployes, sites):
    """Aucun mot de passe (de n'importe quel site) ni clé de signature dans ce qui est déployé."""
    interdits = set()
    for s in sites:
        interdits.update((mots_de_passe(s) or {}).values())
    prive = lire_json(PRIVE, {})
    interdits.update(prive.get('cles_signature', {}).values())
    for p in deployes:
        donnees = p.read_bytes()
        if any(m.encode() in donnees for m in interdits):
            raise Erreur(f'{nom} : un mot de passe ou une clé apparaît dans {p.name}')


def construire(noms, sortie, donnees_personnelles=False, adresses=None, niveaux=None):
    """Construit les sites demandés (tous si noms est vide) ; renvoie {nom: dossier}.
    « niveaux » remplace ceux de PRIVE.json (essais)."""
    config = lire_json(ICI / 'sites.json')
    manifestes = {m['nom']: m for m in map(lire_json, sorted((ICI / 'manifestes').glob('*.json')))}
    inconnus = set(ordre(config)) - set(manifestes) - set(config['existants'])
    if inconnus:
        raise Erreur(f'sites sans manifeste : {inconnus}')
    if adresses is None:
        adresses = lire_json(ICI / 'adresses.json', {})
    urls = adresses.get('sites', {}) | ({'base_id': adresses['base_id']} if adresses.get('base_id') else {})
    hub = config['hub']['nom']
    proteges = noms_proteges(manifestes)
    demandes = noms or [*(n for n in ordre(config) if n in manifestes), hub]
    sortis = {}
    for nom in demandes:
        if nom == hub:
            manifeste = manifeste_hub(config, manifestes, urls)
        elif nom in manifestes:
            manifeste = manifestes[nom]
        else:
            raise Erreur(f'site inconnu : {nom}')
        sortis[nom] = construire_site(manifeste, Path(sortie), config, urls, proteges, donnees_personnelles, niveaux)
    return sortis


def main():
    a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    a.add_argument('sites', nargs='*')
    a.add_argument('--sortie', default=str(ICI / 'construction'))
    a.add_argument('--donnees-personnelles', action='store_true',
                   help='inclure les résultats nominatifs du classement (visibles par l’admin seul)')
    args = a.parse_args()
    try:
        construire(args.sites, args.sortie, args.donnees_personnelles)
    except Erreur as e:
        sys.exit(f'ERREUR : {e}')


if __name__ == '__main__':
    main()
