#!/usr/bin/env python3
"""Parcours dans un vrai navigateur sans écran : formulaire de connexion, cookie, pages des projets
hébergées, images, formulaire des réglages, déconnexion. Les requêtes vers l'extérieur sont bloquées.

Linux :
  O=<dossier des outils de test>
  PYTHONPATH=$O/py PLAYWRIGHT_BROWSERS_PATH=$O/browsers python3 -B navigateur.py [--captures DOSSIER]
"""
import argparse
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
import local  # noqa: E402
from local import Serveur, mots_factices  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

reussis, echecs = 0, []


def verifier(condition, nom, detail=''):
    global reussis
    if condition:
        reussis += 1
    else:
        echecs.append(f'{nom} {detail}'.strip())
        print('  ÉCHEC ' + nom + (f'  -> {detail}' if detail else ''), flush=True)


def surveiller(page, base, erreurs):
    page.on('pageerror', lambda e: erreurs.append(f'{page.url} : {e}'))
    page.on('console', lambda m: erreurs.append(f'{page.url} : {m.text}')
            if m.type == 'error' and 'net::ERR_' not in m.text else None)
    page.on('response', lambda r: erreurs.append(f'{r.status} {r.url}')
            if r.status >= 400 and r.url.startswith(base) and not r.url.endswith('favicon.ico') else None)


def entrer(page, base, mdp):
    page.goto(base + '/')
    page.fill('input[name=mdp]', mdp)
    page.click('form[action="/connexion"] button')
    page.wait_for_load_state('load')


def images_chargees(page):
    return page.evaluate("""async () => {
        for (const i of document.images) { i.loading = 'eager'; try { await i.decode(); } catch (e) {} }
        return [...document.images].filter(i => !i.naturalWidth).map(i => i.src);
    }""")


def choisir_theme(page, choix):
    page.click('[data-menu=theme] > button')
    page.click(f'[data-t={choix}]')


def theme_memorise(page, nom):
    """Auto suit le système, Clair et Sombre l’emportent sur lui, et le choix reste après rechargement."""
    clair, sombre = 'rgb(242, 242, 244)', 'rgb(0, 0, 0)'
    for choix, systeme, fond in (('sombre', 'light', sombre), ('clair', 'dark', clair), ('auto', 'dark', sombre),
                                 ('auto', 'light', clair)):
        page.emulate_media(color_scheme=systeme)
        choisir_theme(page, choix)
        page.reload(wait_until='load')
        vu = page.evaluate("""async () => { await document.fonts.ready; return [
            document.documentElement.dataset.theme, getComputedStyle(document.body).backgroundColor,
            document.querySelector('[data-t][aria-pressed=true]').dataset.t,
            [...document.fonts].some(f => f.status === 'error')]; }""")
        verifier(vu == [choix, fond, choix, False], f'{nom} : thème {choix} (système {systeme})', vu)
    verifier(page.evaluate("[...document.fonts].some(f => f.status === 'loaded')"), f'{nom} : polices chargées')
    # Une page hébergée qui enregistre son propre thème sous « theme » ne doit pas toucher à ce choix.
    choisir_theme(page, 'sombre')
    page.evaluate("localStorage.setItem('theme', 'light')")
    page.reload(wait_until='load')
    vu = page.evaluate('document.documentElement.dataset.theme')
    verifier(vu == 'sombre', f'{nom} : thème indépendant de celui des pages hébergées', vu)
    choisir_theme(page, 'auto')


def menus(page, nom):
    """Un seul menu ouvert ; Échap et un clic dehors le ferment ; il s’ouvre au clavier."""
    ouverts = lambda: page.locator('.menu > div:visible').count()
    bouton = page.locator('[data-menu=theme] > button')
    bouton.focus()
    page.keyboard.press('Enter')
    un = ouverts()
    page.keyboard.press('Escape')
    verifier((un, ouverts()) == (1, 0) and bouton.evaluate('b => b === document.activeElement'),
             f'{nom} : menu au clavier, fermé par Échap')
    bouton.click()
    page.mouse.click(5, 400)
    verifier(ouverts() == 0, f'{nom} : menu fermé par un clic dehors')


def langues(navigateur, s, nom, mots):
    """Langue du navigateur par défaut, choix gardé après rechargement et sur la page de connexion."""
    attendus = {'fr': ('fr', 'Présentation', 'Déconnexion', 'Mot de passe'),
                'en': ('en-GB', 'Overview', 'Log out', 'Password'), 'zh': ('zh-CN', '简介', '退出登录', '密码')}
    for locale, code in (('fr-FR', 'fr'), ('en-US', 'en'), ('zh-CN', 'zh'), ('de-DE', 'en')):
        contexte = navigateur.new_context(locale=locale, viewport={'width': 375, 'height': 800})
        page = contexte.new_page()
        erreurs = []
        surveiller(page, s.base, erreurs)
        entrer(page, s.base, mots['MDP_VISITEUR'])
        vu = lambda: (page.get_attribute('html', 'lang'), page.locator('h2').first.inner_text(),
                      page.locator('form[action="/deconnexion"] button').inner_text())
        verifier(vu() == attendus[code][:3], f'{nom} : navigateur {locale} → {code}', vu())
        contexte_langue = code
        for choix in ('zh', 'en', 'fr'):
            if choix == contexte_langue:
                continue
            page.click('[data-menu=langue] > button')
            with page.expect_navigation():
                page.click(f'[data-l={choix}]')
            page.reload(wait_until='load')
            verifier(vu() == attendus[choix][:3], f'{nom} : {locale}, choix {choix} gardé', vu())
            contexte_langue = choix
        verifier(page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'{nom} : {locale} tient en 375 px')
        page.click('form[action="/deconnexion"] button')
        page.wait_for_load_state('load')
        verifier(page.locator('label').inner_text() == attendus[contexte_langue][3], f'{nom} : {locale}, connexion traduite')
        verifier(not erreurs, f'{nom} : aucune erreur dans le navigateur ({locale})', erreurs[:8])
        contexte.close()


def parcourir(navigateur, s, nom, mots, captures):
    for niveau in ('admin', 'visiteur'):
        contexte = navigateur.new_context(viewport={'width': 1100, 'height': 800}, locale='fr-FR')
        contexte.route('**/*', lambda route: route.continue_()
                       if route.request.url.startswith((s.base, 'data:', 'blob:')) else route.abort())
        page = contexte.new_page()
        erreurs = []
        surveiller(page, s.base, erreurs)
        entrer(page, s.base, mots[f'MDP_{niveau.upper()}'])
        verifier(page.locator('form[action="/deconnexion"]').count() == 1,
                 f'{nom} : connexion {niveau} par le formulaire', page.url)
        verifier([c['name'] for c in contexte.cookies()] == ['__Host-session'], f'{nom} : cookie accepté',
                 contexte.cookies())
        verifier(not images_chargees(page), f'{nom} : images de l’accueil {niveau}', images_chargees(page))
        if page.locator('section[data-type=projet], section[data-type=captures]').count():
            verifier(page.locator('section img').count() > 0, f'{nom} : des aperçus sur l’accueil {niveau}')
        if niveau == 'admin':
            theme_memorise(page, nom)
            menus(page, nom)
        if captures:
            page.screenshot(path=str(captures / f'{nom}-{niveau}.png'), full_page=False)
        liens = page.eval_on_selector_all('section[data-type=page] a, section[data-type=fichiers] a[href$=".html"]',
                                          'l => l.map(a => a.href)')
        verifier(liens or not page.locator('section[data-type=page]').count(), f'{nom} : liens des pages {niveau}')
        for lien in liens:
            p = contexte.new_page()
            surveiller(p, s.base, erreurs)
            p.goto(lien, wait_until='load')
            p.wait_for_timeout(700)
            verifier(p.locator('body').inner_text().strip() != '' and 'Introuvable' not in p.title(),
                     f'{nom} : {niveau} ouvre {lien.split("/c/")[1]}')
            if 'interactif' in lien or lien.endswith('_usaco.html') and 'index' not in lien:
                p.wait_for_selector('mjx-container', state='attached', timeout=30000)
                p.eval_on_selector_all('details', 'l => l.forEach(d => d.open = true)')
                p.wait_for_timeout(500)
                verifier(not images_chargees(p), f'{nom} : figures de {lien.split("/")[-1]}', images_chargees(p))
            if lien.endswith('exploitation/image.html'):
                p.click('#btnSample')
                p.wait_for_timeout(500)
                attendu = niveau == 'admin' and 'avec-donnees' in str(s.journal)
                verifier((p.locator('#out canvas').count() > 0) == attendu,
                         f'{nom} : exemple {"chargé" if attendu else "absent"} pour {niveau}')
            if lien.endswith('creation_json/index.html'):
                texte = p.locator('#course').inner_text()
                reel = niveau == 'admin' and 'avec-donnees' in str(s.journal)
                verifier(('Aucune course' in texte) != reel, f'{nom} : liste des courses {niveau}')
                p.keyboard.press('y')
            if captures and niveau == 'admin':
                p.screenshot(path=str(captures / f'{nom}-{lien.split("/")[-1]}.png'))
            p.close()
        if niveau == 'admin':
            page.click('a[href="/reglages"]')
            page.wait_for_load_state('load')
            cases = page.locator('input[type=checkbox]')
            avant = [cases.nth(i).is_checked() for i in range(cases.count())]
            verifier(len(avant) > 0, f'{nom} : tableau des réglages')
            cases.first.click()
            page.click('button:has-text("Enregistrer")')
            page.wait_for_load_state('load')
            verifier('Réglages enregistrés.' in page.content() and cases.first.is_checked() != avant[0],
                     f'{nom} : réglage enregistré par le formulaire', page.url)
            if captures:
                page.screenshot(path=str(captures / f'{nom}-reglages.png'))
            page.click('button[name=defaut]')
            page.wait_for_load_state('load')
            verifier([cases.nth(i).is_checked() for i in range(cases.count())] == avant,
                     f'{nom} : retour aux valeurs par défaut')
            page.click('a[href="/"]')
        page.click('form[action="/deconnexion"] button')
        page.wait_for_load_state('load')
        verifier(page.locator('input[name=mdp]').count() == 1 and not contexte.cookies(),
                 f'{nom} : déconnexion {niveau}', contexte.cookies())
        verifier(not erreurs, f'{nom} : aucune erreur dans le navigateur ({niveau})', erreurs[:8])
        contexte.close()


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--captures')
    args = a.parse_args()
    captures = Path(args.captures) if args.captures else None
    if captures:
        captures.mkdir(parents=True, exist_ok=True)
    travail = Path(tempfile.mkdtemp(prefix='essai-hub-nav-'))
    try:
        sites = local.preparer(travail)
        avec = local.construire.construire(['classement-courses'], travail / 'avec-donnees', True, adresses={})
        with sync_playwright() as p:
            navigateur = p.chromium.launch()
            for nom, dossier in [*sites.items(), ('classement-courses', avec['classement-courses'])]:
                print('==', nom, '(avec données)' if 'avec-donnees' in str(dossier) else '', flush=True)
                mots = mots_factices(nom)
                local.sql(travail, dossier, 'DELETE FROM essais')
                with Serveur(travail, dossier, mots) as s:
                    parcourir(navigateur, s, nom, mots, captures)
                    if nom == 'essai-traduit':
                        local.sql(travail, dossier, 'DELETE FROM essais')
                        langues(navigateur, s, nom, mots)
            navigateur.close()
    finally:
        shutil.rmtree(travail, ignore_errors=True)
    print(f'\n{reussis} réussis, {len(echecs)} échecs')
    for e in echecs:
        print('  - ' + e)
    sys.exit(1 if echecs else 0)


if __name__ == '__main__':
    main()
