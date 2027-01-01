"""Outils communs aux essais : construction dans un dossier temporaire, D1 locale, wrangler pages dev.

Tout se passe sur la machine, avec des mots de passe factices ; rien n'est écrit dans le projet.
"""
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from http.client import HTTPConnection, HTTPException
from pathlib import Path

sys.dont_write_bytecode = True
HUB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HUB))
import construire  # noqa: E402
import deployer  # noqa: E402

TRADUIT = HUB / 'manifestes' / 'essais' / 'traduit.json'  # un site fr / en / zh, jamais mis en ligne
CLE_TEST = 'cle-de-signature-factice-' + secrets.token_hex(16)


def mots_factices(site, niveaux=('admin', 'visiteur', 'famille')):
    return {f'MDP_{n.upper()}': f'{n}-factice-{construire.nom_compact(site)}' for n in niveaux}


def environnement(travail):
    env = dict(os.environ, CI='1', WRANGLER_SEND_METRICS='false', WRANGLER_LOG_PATH=str(travail / 'journaux'),
               XDG_CONFIG_HOME=str(travail / 'config'), CLOUDFLARE_CF_FETCH_ENABLED='false')
    env.pop('CLOUDFLARE_API_TOKEN', None)
    return env


def preparer(travail, donnees_personnelles=False, sous_dossier='sites', niveaux=None):
    """Construit tous les sites et crée la base D1 locale commune ; renvoie {nom: dossier}."""
    travail = Path(travail)
    sites = construire.construire([], travail / sous_dossier, donnees_personnelles, adresses={}, niveaux=niveaux)
    wrangler = deployer.commande_wrangler()
    config = construire.lire_json(HUB / 'sites.json')
    manifestes = {p.stem: construire.lire_json(p) for p in (HUB / 'manifestes').glob('*.json')}
    traduit = construire.lire_json(TRADUIT)
    sites[traduit['nom']] = construire.construire_site(traduit, travail / sous_dossier, config, {},
                                                       construire.noms_proteges(manifestes), donnees_personnelles, niveaux)
    subprocess.run([*wrangler, 'd1', 'execute', config['base'], '--local', '--persist-to', str(travail / 'd1'),
                    '--file', str(HUB / 'schema.sql')], cwd=sites[config['hub']['nom']], env=environnement(travail),
                   check=True, capture_output=True, text=True)
    return sites


def sql(travail, dossier, commande):
    wrangler = deployer.commande_wrangler()
    config = construire.lire_json(HUB / 'sites.json')
    r = subprocess.run([*wrangler, 'd1', 'execute', config['base'], '--local', '--persist-to', str(Path(travail) / 'd1'),
                        '--command', commande, '--json'], cwd=dossier, env=environnement(Path(travail)), check=True,
                       capture_output=True, text=True)
    return json.loads(r.stdout[r.stdout.index('['):])[0]['results']


def port_libre():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Serveur:
    """wrangler pages dev sur un site construit, avec les secrets donnés."""

    erreurs = []  # réponses 500 reçues par tous les essais

    def __init__(self, travail, dossier, secrets_, cle=CLE_TEST):
        travail, dossier = Path(travail), Path(dossier)
        valeurs = dict(secrets_)
        if cle is not None:
            valeurs['CLE_SIGNATURE'] = cle
        (dossier / '.dev.vars').write_text(''.join(f'{k}="{v}"\n' for k, v in valeurs.items()), encoding='utf-8')
        self.port = port_libre()
        self.base = f'http://127.0.0.1:{self.port}'
        self.journal = dossier / 'wrangler.log'
        self.sortie = open(self.journal, 'w', encoding='utf-8')
        self.processus = subprocess.Popen(
            [*deployer.commande_wrangler(), 'pages', 'dev', 'public', '--ip', '127.0.0.1', '--port', str(self.port),
             '--inspector-port', str(port_libre()), '--persist-to', str(travail / 'd1'),
             '--show-interactive-dev-session=false'],
            cwd=dossier, env=environnement(travail), stdout=self.sortie, stderr=subprocess.STDOUT,
            start_new_session=True)
        fin = time.time() + 90
        while time.time() < fin:
            if self.processus.poll() is not None:
                break
            try:
                self.requete('GET', '/robots.txt')
                return
            except (OSError, HTTPException):
                time.sleep(0.3)
        self.arreter()
        raise RuntimeError('wrangler pages dev ne démarre pas :\n' + self.journal.read_text()[-3000:])

    def requete(self, methode, chemin, entetes=None, corps=None, cookie=None):
        """Requête brute : le chemin part tel quel et aucune redirection n'est suivie."""
        c = HTTPConnection('127.0.0.1', self.port, timeout=30)
        try:
            entetes = dict(entetes or {})
            if cookie:
                entetes['Cookie'] = cookie
            c.request(methode, chemin, body=corps, headers=entetes)
            r = c.getresponse()
            if r.status >= 500 and r.status != 503 and methode != 'TRACE':
                self.erreurs.append(f'{r.status} {methode} {chemin}')
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            c.close()

    def formulaire(self, chemin, champs, cookie=None, origine=True, entetes=None):
        e = {'Content-Type': 'application/x-www-form-urlencoded', **(entetes or {})}
        if origine:
            e['Origin'] = self.base if origine is True else origine
        return self.requete('POST', chemin, e, urllib.parse.urlencode(champs), cookie)

    def connexion(self, mdp, ip=None, origine=True, suite=None):
        champs = {'mdp': mdp} | ({'suite': suite} if suite is not None else {})
        statut, entetes, corps = self.formulaire('/connexion', champs, origine=origine,
                                                 entetes={'CF-Connecting-IP': ip} if ip else None)
        jeton = entetes.get('set-cookie', '').split(';')[0] or None
        return statut, entetes, jeton

    def arreter(self):
        if self.processus.poll() is None:
            os.killpg(self.processus.pid, signal.SIGTERM)
            try:
                self.processus.wait(15)
            except subprocess.TimeoutExpired:
                os.killpg(self.processus.pid, signal.SIGKILL)
                self.processus.wait()
        self.sortie.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.arreter()
