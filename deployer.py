#!/usr/bin/env python3
"""Met en ligne les sites sur Cloudflare Pages (plan gratuit). Sans --executer : essai à blanc, rien n'est envoyé.

Usage : python3 deployer.py [site ...] [--executer] [--donnees-personnelles]

Sans nom de site : tous les nouveaux sites. Le hub est toujours reconstruit et redéployé en dernier, avec les
adresses réelles. Étapes : base D1 commune et schéma, projets Pages, fail_open désactivé, secrets, déploiement,
contrôle en ligne. Jeton : variables CLOUDFLARE_API_TOKEN et CLOUDFLARE_ACCOUNT_ID, sinon ../ACCES_PRIVES.md.
Mots de passe et clés de signature : PRIVE.json (jamais déployé, jamais affiché).
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

sys.dont_write_bytecode = True
import construire  # noqa: E402

ICI = Path(__file__).resolve().parent
ADRESSES = ICI / 'adresses.json'
PRIVE = ICI / 'PRIVE.json'
SORTIE = ICI / 'construction'


class Echec(Exception):
    pass


def acces():
    env = dict(os.environ)
    if not (env.get('CLOUDFLARE_API_TOKEN') and env.get('CLOUDFLARE_ACCOUNT_ID')):
        texte = (ICI.parent / 'ACCES_PRIVES.md').read_text(encoding='utf-8')
        jeton = re.search(r'CLOUDFLARE_API_TOKEN=([A-Za-z0-9_\-]{20,})', texte)
        compte = re.search(r'CLOUDFLARE_ACCOUNT_ID=([0-9a-f]{32})', texte)
        if not (jeton and compte):
            raise Echec('jeton ou identifiant de compte introuvable dans ACCES_PRIVES.md')
        env['CLOUDFLARE_API_TOKEN'], env['CLOUDFLARE_ACCOUNT_ID'] = jeton.group(1), compte.group(1)
    env['WRANGLER_SEND_METRICS'] = 'false'
    return env


def commande_wrangler():
    cle = ICI.parents[2]  # racine de la clé
    node = sorted((cle / 'outils').glob('node-v*-linux-x64/bin/node'))
    js = cle / 'outils' / 'wrangler-install' / 'node_modules' / 'wrangler' / 'bin' / 'wrangler.js'
    if sys.platform.startswith('linux') and node and js.exists():
        return [str(node[-1]), str(js)]
    w = shutil.which('wrangler', path=os.path.expanduser('~/cf-tools/node_modules/.bin')) or shutil.which('wrangler')
    if not w:
        raise Echec('wrangler introuvable (Windows : npm install wrangler@4 dans un dossier temporaire, puis PATH)')
    return [w]


class Cloudflare:
    def __init__(self, env):
        self.env = env
        self.base = f'https://api.cloudflare.com/client/v4/accounts/{env["CLOUDFLARE_ACCOUNT_ID"]}'
        self.wrangler = commande_wrangler()

    def api(self, methode, chemin, corps=None, absent_ok=False):
        # Le jeton passe par l'entrée standard de curl : jamais dans la liste des processus.
        config = f'header = "Authorization: Bearer {self.env["CLOUDFLARE_API_TOKEN"]}"\n'
        commande = ['curl', '-sS', '--max-time', '60', '-X', methode, '--config', '-', self.base + chemin]
        if corps is not None:
            commande += ['-H', 'Content-Type: application/json', '--data-binary', json.dumps(corps)]
        r = subprocess.run(commande, input=config, capture_output=True, text=True, encoding='utf-8', check=True)
        reponse = json.loads(r.stdout)
        if not reponse.get('success'):
            codes = [e.get('code') for e in reponse.get('errors', [])]
            if absent_ok and 8000007 in codes:  # projet Pages inexistant
                return None
            raise Echec(f'API {methode} {chemin.split("?")[0]} : {reponse.get("errors")}')
        return reponse['result']

    def lancer(self, *args, entree=None, dossier=None):
        r = subprocess.run([*self.wrangler, *args], input=entree, cwd=dossier, env=self.env, text=True,
                           encoding='utf-8', capture_output=True)
        if r.returncode:
            raise Echec(f'wrangler {" ".join(args[:3])} : {r.stderr[-2000:] or r.stdout[-2000:]}')
        return r.stdout


def lire_adresses():
    return construire.lire_json(ADRESSES, {'sites': {}})


def ecrire_json(chemin, donnees):
    chemin.write_text(json.dumps(donnees, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def secrets_du_site(nom, prive):
    """{nom du secret: valeur} ; crée la clé de signature du site si elle manque."""
    mots = construire.mots_de_passe(nom)
    if not mots or not mots.get('admin'):
        raise Echec(f'{nom} : aucun mot de passe administrateur dans PRIVE.json')
    for niveau, mot in mots.items():
        if not re.fullmatch(r'[a-z0-9]+', niveau) or len(mot) < 6:
            raise Echec(f'{nom} : niveau ou mot de passe refusé pour « {niveau} » (6 caractères au moins)')
        if niveau != 'admin' and mot == mots['admin']:
            raise Echec(f'{nom} : « {niveau} » a le même mot de passe que l’administrateur')
    cles = prive.setdefault('cles_signature', {})
    if nom not in cles:
        cles[nom] = secrets.token_urlsafe(48)
        ecrire_json(PRIVE, prive)
    return {**{f'MDP_{n.upper()}': m for n, m in mots.items()}, 'CLE_SIGNATURE': cles[nom]}


def base_commune(cf, nom_base, adresses):
    bases = cf.api('GET', f'/d1/database?name={urllib.parse.quote(nom_base)}')
    trouvee = next((b for b in bases if b['name'] == nom_base), None)
    if trouvee and not adresses.get('base_id'):
        print(f'La base {nom_base} existe déjà : elle est réutilisée.')
    base = trouvee or cf.api('POST', '/d1/database', {'name': nom_base})
    adresses['base_id'] = base['uuid']
    ecrire_json(ADRESSES, adresses)
    schema = (ICI / 'schema.sql').read_text(encoding='utf-8')
    cf.api('POST', f'/d1/database/{base["uuid"]}/query', {'sql': schema})
    print(f'Base {nom_base} prête (schéma appliqué).')


def projet(cf, nom, adresses, reutiliser):
    p = cf.api('GET', f'/pages/projects/{nom}', absent_ok=True)
    if p and nom not in adresses['sites'] and not reutiliser:
        raise Echec(f'un projet Pages « {nom} » existe déjà et n’a pas été créé par ce script : '
                    'vérifier, puis relancer avec --reutiliser pour l’écraser')
    p = p or cf.api('POST', '/pages/projects', {'name': nom, 'production_branch': 'main'})
    adresses['sites'][nom] = 'https://' + p['subdomain']
    ecrire_json(ADRESSES, adresses)
    print(f'{nom} : {adresses["sites"][nom]}')
    return p.get('production_branch') or 'main'


def exiger_ferme(cf, nom, deja_en_ligne=False):
    config = cf.api('GET', f'/pages/projects/{nom}')['deployment_configs']['production']
    if config.get('fail_open') is not False:
        etat = 'le site VIENT d’être publié avec' if deja_en_ligne else 'rien n’a été publié,'
        raise Echec(f'{nom} : {etat} fail_open actif (réglage « Fail closed » à faire dans le tableau de bord)')
    return config


def proteger_et_deployer(cf, nom, prive, branche):
    # Sans cela, quota quotidien épuisé, Pages servirait les fichiers sans passer par la protection.
    ferme = {'fail_open': False}
    cf.api('PATCH', f'/pages/projects/{nom}', {'deployment_configs': {'production': ferme, 'preview': ferme}})
    exiger_ferme(cf, nom)
    valeurs = secrets_du_site(nom, prive)
    for cle, valeur in valeurs.items():
        cf.lancer('pages', 'secret', 'put', cle, '--project-name', nom, entree=valeur + '\n', dossier=SORTIE / nom)
    cf.lancer('pages', 'deploy', 'public', '--project-name', nom, '--branch', branche, '--commit-dirty=true',
              dossier=SORTIE / nom)
    config = exiger_ferme(cf, nom, deja_en_ligne=True)
    en_trop = [k for k in (config.get('env_vars') or {}) if k.startswith('MDP_') and k not in valeurs]
    if en_trop:
        print(f'  Secrets devenus inutiles (niveaux absents de PRIVE.json, ignorés par le serveur) : {", ".join(en_trop)}')
    print(f'{nom} : déployé.')


def curl(*args):
    r = subprocess.run(['curl', '-sS', '--max-time', '30', '-o', os.devnull, '-w', '%{http_code}', *args],
                       capture_output=True, text=True, encoding='utf-8')
    return r.stdout.strip()


def controler(nom, adresse):
    """Vérifie en ligne : page de connexion, contenu et fichiers fermés sans session, connexion visiteur."""
    attendus = [('accueil', '200', curl(adresse + '/')),
                ('contenu sans session', '303', curl(adresse + '/c/index.html')),
                ('fichier brut', '404', curl(adresse + '/f/0'))]
    mots = construire.mots_de_passe(nom)
    if mots.get('visiteur'):
        with tempfile.NamedTemporaryFile('w', delete=False, encoding='utf-8') as f:
            f.write(urllib.parse.urlencode({'mdp': mots['visiteur']}))
        try:
            attendus.append(('connexion visiteur', '303',
                             curl('-H', f'Origin: {adresse}', '--data-binary', '@' + f.name, adresse + '/connexion')))
        finally:
            os.unlink(f.name)
    ecarts = [f'{quoi} : {obtenu} au lieu de {voulu}' for quoi, voulu, obtenu in attendus if obtenu != voulu]
    print(f'{nom} : ' + ('contrôle réussi.' if not ecarts else 'ÉCARTS : ' + ' ; '.join(ecarts) +
                         ' (une adresse neuve met parfois une à deux minutes à répondre)'))


def liens_sans_reponse(demandes):
    """Liens externes annoncés par les sites (dépôts GitHub…) qui ne répondent pas encore."""
    liens = {c['url'] for n in demandes if (ICI / 'manifestes' / f'{n}.json').exists()
             for c in construire.lire_json(ICI / 'manifestes' / f'{n}.json')['contenus'] if c.get('url')}
    hub = construire.lire_json(ICI / 'sites.json')['hub']
    if hub['nom'] in demandes and hub.get('depot'):
        liens.add(hub['depot'])
    return sorted(u for u in liens if curl('-IL', u) != '200')


def main():
    a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    a.add_argument('sites', nargs='*')
    a.add_argument('--executer', action='store_true', help='mettre réellement en ligne')
    a.add_argument('--donnees-personnelles', action='store_true',
                   help='inclure les résultats nominatifs du classement (visibles par l’admin seul)')
    a.add_argument('--reutiliser', action='store_true', help='écraser un projet Pages existant du même nom')
    args = a.parse_args()

    config = construire.lire_json(ICI / 'sites.json')
    hub = config['hub']['nom']
    nouveaux = [n for n in construire.ordre(config) if (ICI / 'manifestes' / f'{n}.json').exists()]
    inconnus = set(args.sites) - set(nouveaux) - {hub}
    if inconnus:
        raise Echec(f'sites inconnus : {", ".join(sorted(inconnus))}')
    demandes = [n for n in (args.sites or nouveaux) if n != hub] + [hub]

    if not args.executer:
        with tempfile.TemporaryDirectory() as essai:
            construire.construire(demandes, essai, args.donnees_personnelles)
        print('\nEssai à blanc (rien n’est envoyé). Avec --executer :')
        print(f'  1. base D1 {config["base"]} (créée si absente), schéma appliqué')
        for n in demandes:
            niveaux = ', '.join(sorted(construire.mots_de_passe(n) or {})) or 'PRIVE.json absent !'
            print(f'  2. {n} : projet Pages, fail_open désactivé, secrets (niveaux : {niveaux} ; clé de signature), '
                  'déploiement, contrôle')
        return

    if not PRIVE.exists():
        raise Echec('PRIVE.json absent')
    prive = construire.lire_json(PRIVE)
    cf = Cloudflare(acces())
    adresses = lire_adresses()
    adresses.setdefault('sites', {})
    base_commune(cf, config['base'], adresses)
    branches = {n: projet(cf, n, adresses, args.reutiliser) for n in demandes}
    for n in demandes:  # le hub est le dernier : toutes les adresses sont connues
        construire.construire([n], SORTIE, args.donnees_personnelles, adresses)
        proteger_et_deployer(cf, n, prive, branches[n])
    for n in demandes:
        controler(n, adresses['sites'][n])
    for lien in liens_sans_reponse(demandes):
        print(f'ATTENTION : lien sans réponse (dépôt à créer ?) : {lien}')
    print('\nÀ faire ensuite : ajouter les adresses dans ../projets.json (« acces » : « mot de passe »), relancer '
          '../construire.py, et noter les sites dans ../ACCES_PRIVES.md.')


if __name__ == '__main__':
    try:
        main()
    except (Echec, construire.Erreur, subprocess.CalledProcessError) as e:
        sys.exit(f'ERREUR : {e}')
