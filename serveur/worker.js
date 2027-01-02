// Serveur commun à tous les sites (Cloudflare Pages, mode avancé _worker.js).
// construire.py place devant ce code : SITE (manifeste du site) et GABARITS (pages HTML de gabarits/).
//
// Tout passe par ici. Un contenu n'est servi que s'il figure dans SITE.fichiers (liste blanche) ET s'il est
// visible pour le niveau de la session. Les fichiers déployés portent un nom aléatoire (f/<hasard>) que rien
// ne publie : même si Cloudflare servait les fichiers sans passer par ce code, on ne pourrait pas les deviner.

// Durée d'une session : plus courte pour l'administrateur (un cookie copié reste valable jusqu'à l'échéance).
const duree = niveau => (niveau === 'admin' ? 7 : 30) * 24 * 3600;
const COOKIE = '__Host-session';
const LIMITES = [
  { cle: ip => 'ip|' + ip, max: 5, fenetre: 900 },
  // Plafond bas : chaque essai compté écrit dans D1, dont le quota quotidien est partagé par tout le compte.
  { cle: () => 'site', max: 40, fenetre: 3600 },
];
const ENTETES = {
  'x-content-type-options': 'nosniff',
  'x-robots-tag': 'noindex, nofollow',
  'referrer-policy': 'same-origin',
};
const CSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; font-src data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

export default {
  async fetch(request, env, ctx) {
    // Une page reste à écrire après le routage : sa langue dépend de la requête.
    const ecrire = r => r instanceof Response ? r : page(r, langueDe(request));
    try {
      return ecrire(await router(request, env, ctx));
    } catch (e) {
      console.error(e && e.stack || e);
      return ecrire(message(500, 'm_erreur', 'm_erreur_serveur'));
    }
  },
};

// ---------- langues ----------

// Textes des pages ; ceux des contenus viennent du manifeste (« traductions » et une clé par langue dans un contenu).
const MOTS = {
  fr: {
    m_lang: 'fr', m_court: 'FR', m_nom: 'Français', m_langue: 'Langue', m_theme: 'Thème', m_auto: 'Auto',
    m_clair: 'Clair', m_sombre: 'Sombre', m_qui: 'Qui voit quoi', m_deconnexion: 'Déconnexion',
    m_vide: 'Rien à afficher pour cet accès.', m_position: 'Position dans la vidéo', m_lire: 'Lire', m_pause: 'Pause',
    m_protege: 'Site protégé', m_mdp: 'Mot de passe', m_entrer: 'Entrer', m_incorrect: 'Mot de passe incorrect.',
    m_essais: 'Trop d’essais. Réessaie dans {n} min.', m_accueil: 'Accueil', m_retour: '‹ Retour',
    m_enregistres: 'Réglages enregistrés.', m_donnees: 'Données personnelles', m_invite: 'visiteur',
    m_admin_tout: 'L’administrateur voit toujours tout.', m_enregistrer: 'Enregistrer',
    m_defaut: 'Revenir aux valeurs par défaut', m_aucun: 'Aucun autre mot de passe n’est configuré.',
    m_introuvable: 'Introuvable', m_page_introuvable: 'Cette page n’existe pas ou n’est pas accessible avec ce mot de passe.',
    m_mauvaise_adresse: 'Cette adresse n’est pas celle du site.', m_indisponible: 'Indisponible',
    m_non_configure: 'Ce site n’est pas configuré.', m_refuse: 'Refusé', m_methode: 'Méthode non autorisée.',
    m_trop_longue: 'Requête trop longue.', m_refusee: 'Requête refusée.', m_erreur: 'Erreur',
    m_erreur_serveur: 'Erreur du serveur.',
  },
  en: {
    m_lang: 'en-GB', m_court: 'EN', m_nom: 'English (UK)', m_langue: 'Language', m_theme: 'Theme', m_auto: 'Auto',
    m_clair: 'Light', m_sombre: 'Dark', m_qui: 'Who sees what', m_deconnexion: 'Log out',
    m_vide: 'Nothing to show with this access.', m_position: 'Position in the video', m_lire: 'Play', m_pause: 'Pause',
    m_protege: 'Protected site', m_mdp: 'Password', m_entrer: 'Enter', m_incorrect: 'Incorrect password.',
    m_essais: 'Too many attempts. Try again in {n} min.', m_accueil: 'Home', m_retour: '‹ Back',
    m_enregistres: 'Settings saved.', m_donnees: 'Personal data', m_invite: 'visitor',
    m_admin_tout: 'The administrator always sees everything.', m_enregistrer: 'Save',
    m_defaut: 'Restore defaults', m_aucun: 'No other password is set up.',
    m_introuvable: 'Not found', m_page_introuvable: 'This page does not exist or cannot be opened with this password.',
    m_mauvaise_adresse: 'This is not the address of the site.', m_indisponible: 'Unavailable',
    m_non_configure: 'This site is not set up.', m_refuse: 'Refused', m_methode: 'Method not allowed.',
    m_trop_longue: 'Request too long.', m_refusee: 'Request refused.', m_erreur: 'Error',
    m_erreur_serveur: 'Server error.',
  },
  zh: {
    m_lang: 'zh-CN', m_court: '中', m_nom: '中文（简体）', m_langue: '语言', m_theme: '主题', m_auto: '自动',
    m_clair: '浅色', m_sombre: '深色', m_qui: '可见内容设置', m_deconnexion: '退出登录',
    m_vide: '当前访问权限下没有可显示的内容。', m_position: '视频进度', m_lire: '播放', m_pause: '暂停',
    m_protege: '受保护的网站', m_mdp: '密码', m_entrer: '进入', m_incorrect: '密码错误。',
    m_essais: '尝试次数过多。请在 {n} 分钟后重试。', m_accueil: '首页', m_retour: '‹ 返回',
    m_enregistres: '设置已保存。', m_donnees: '个人数据', m_invite: '访客',
    m_admin_tout: '管理员始终可以看到全部内容。', m_enregistrer: '保存',
    m_defaut: '恢复默认设置', m_aucun: '尚未设置其他密码。',
    m_introuvable: '页面不存在', m_page_introuvable: '该页面不存在，或无法用此密码访问。',
    m_mauvaise_adresse: '此地址不是本网站的地址。', m_indisponible: '暂不可用',
    m_non_configure: '本网站尚未完成配置。', m_refuse: '已拒绝', m_methode: '不允许的请求方式。',
    m_trop_longue: '请求过长。', m_refusee: '请求被拒绝。', m_erreur: '错误',
    m_erreur_serveur: '服务器错误。',
  },
};

// Un site sans traductions reste en français, sans bouton de langue.
const LANGUES = ['fr', ...Object.keys(SITE.traductions || {})];

// Le choix fait sur le site, sinon la langue du navigateur : la première connue parmi celles qu'il demande, anglais
// s'il n'en demande aucune de connue, français s'il ne dit rien.
function langueDe(request) {
  if (LANGUES.length === 1) return 'fr';
  const choix = /(?:^|;)\s*langue=([a-z]+)/.exec(request.headers.get('cookie') || '');
  if (choix && LANGUES.includes(choix[1])) return choix[1];
  const voulues = (request.headers.get('accept-language') || '').split(',').map(v => {
    const [code, ...options] = v.split(';').map(s => s.trim());
    const q = options.find(o => o.startsWith('q='));
    return { code: code.split('-')[0].toLowerCase(), q: q ? Number(q.slice(2)) : 1 };
  }).filter(v => v.code && v.q > 0).sort((a, b) => b.q - a.q);
  if (!voulues.length) return 'fr';
  const connue = voulues.find(v => LANGUES.includes(v.code));
  return connue ? connue.code : LANGUES.includes('en') ? 'en' : 'fr';
}

const traduire = (c, langue) => (c[langue] ? { ...c, ...c[langue] } : c);

async function router(request, env, ctx) {
  const url = new URL(request.url);
  // Seule l'adresse de production répond : chaque ancien déploiement (<hasard>.projet.pages.dev) reste en ligne
  // avec ses anciens secrets et ses anciens fichiers.
  if (SITE.hote && url.hostname !== SITE.hote)
    return message(404, 'm_introuvable', 'm_mauvaise_adresse');
  const mdps = motsDePasse(env);
  if (!configure(env, mdps)) return message(503, 'm_indisponible', 'm_non_configure');
  const chemin = url.pathname;
  const lecture = request.method === 'GET' || request.method === 'HEAD';
  if (!lecture && request.method !== 'POST') return message(405, 'm_refuse', 'm_methode');

  if (chemin === '/robots.txt' && lecture)
    return new Response('User-agent: *\nDisallow: /\n', { headers: { 'content-type': 'text/plain', ...ENTETES } });
  if (chemin === '/connexion')
    return request.method === 'POST' ? connexion(request, env, url, mdps) : rediriger('/');

  const session = await lireSession(request, env, mdps);
  if (chemin === '/deconnexion') {
    if (request.method !== 'POST') return rediriger('/');
    if (!memeOrigine(request, url)) return refus();
    return rediriger('/', { 'set-cookie': cookie('', 0) });
  }
  if (chemin === '/reglages') return reglages(request, env, url, mdps, session, langueDe(request));
  if (chemin === '/' && lecture) {
    if (!session) return pageConnexion(200, destination(url.searchParams.get('suite')));
    // Site qui est lui-même une page (« direct » du manifeste) : la première que ce niveau voit.
    if (SITE.direct.length) {
      const vus = await visibles(env, session.niveau);
      const page_ = SITE.direct.find(p => SITE.fichiers[p].some(f => vus.has(f.c)));
      if (page_) return rediriger(adresse(page_));
    }
    return accueil(env, session, langueDe(request));
  }
  if (chemin.startsWith('/c/') && lecture) return contenu(request, env, ctx, url, session);
  return introuvable();
}

// ---------- mots de passe et niveaux ----------

// Un niveau = un secret MDP_<NIVEAU>. « admin » voit tout ; les autres voient ce que les réglages permettent.
// Seuls les niveaux déclarés à la construction comptent : le secret oublié d'un niveau retiré n'ouvre plus rien.
function motsDePasse(env) {
  const rang = n => (n === 'admin' ? 0 : n === 'visiteur' ? 1 : 2);
  return new Map(Object.keys(env)
    .filter(k => /^MDP_[A-Z0-9]+$/.test(k) && typeof env[k] === 'string' && env[k].length >= 6)
    .map(k => [k.slice(4).toLowerCase(), env[k]])
    .filter(([niveau]) => SITE.niveaux.includes(niveau))
    .sort(([a], [b]) => rang(a) - rang(b) || a.localeCompare(b)));
}

function configure(env, mdps) {
  if (!env.DB || !env.ASSETS || typeof env.CLE_SIGNATURE !== 'string' || env.CLE_SIGNATURE.length < 32) return false;
  if (!mdps.has('admin')) return false;
  // Un autre niveau avec le mot de passe administrateur ouvrirait tout.
  return [...mdps].every(([niveau, mdp]) => niveau === 'admin' || mdp !== mdps.get('admin'));
}

const encodeur = new TextEncoder();
const maintenant = () => Math.floor(Date.now() / 1000);

async function hmac(env, message_) {
  const cle = await crypto.subtle.importKey('raw', encodeur.encode(env.CLE_SIGNATURE),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const octets = new Uint8Array(await crypto.subtle.sign('HMAC', cle, encodeur.encode(message_)));
  return btoa(String.fromCharCode(...octets)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Comparaison en temps constant de deux empreintes.
function egal(a, b) {
  let d = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// La signature dépend du site, du niveau, de l'échéance et du mot de passe : changer un mot de passe ferme
// les sessions de ce niveau, et le cookie d'un site ne vaut rien sur un autre.
const signature = (env, niveau, echeance, mdp) => hmac(env, JSON.stringify(['session', SITE.nom, niveau, echeance, mdp]));

const cookie = (valeur, duree) => `${COOKIE}=${valeur}; Path=/; Max-Age=${duree}; HttpOnly; Secure; SameSite=Lax`;

async function lireSession(request, env, mdps) {
  const recu = (request.headers.get('cookie') || '').split(';').map(s => s.trim())
    .find(s => s.startsWith(COOKIE + '='));
  const m = recu && /^([a-z0-9]+)\.(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(recu.slice(COOKIE.length + 1));
  if (!m) return null;
  const [, niveau, echeance, recue] = m;
  if (!mdps.has(niveau) || Number(echeance) < maintenant()) return null;
  return egal(recue, await signature(env, niveau, Number(echeance), mdps.get(niveau))) ? { niveau } : null;
}

// ---------- connexion ----------

// Adresse de retour après connexion : uniquement une page de ce site.
function destination(suite) {
  return suite && suite.length <= 500 && /^\/(c\/[^\\\x00-\x20\x7f]*|reglages)$/.test(suite) ? suite : '/';
}

// Une adresse IPv6 change facilement à l'intérieur de son préfixe /64 : on limite le préfixe entier.
function prefixeIp(ip) {
  if (!ip.includes(':')) return ip;
  if (ip.includes('.')) return ip.slice(ip.lastIndexOf(':') + 1);
  const [debut, fin] = ip.split('::');
  let groupes = debut ? debut.split(':') : [];
  if (fin !== undefined) {
    const queue = fin ? fin.split(':') : [];
    groupes = [...groupes, ...Array(Math.max(0, 8 - groupes.length - queue.length)).fill('0'), ...queue];
  }
  return groupes.slice(0, 4).map(g => (parseInt(g, 16) || 0).toString(16)).join(':') + '::/64';
}

const COMPTER = 'INSERT INTO essais (cle, n, debut) VALUES (?1, 1, ?2) ' +
  'ON CONFLICT(cle) DO UPDATE SET n = CASE WHEN ?2 - debut >= ?3 THEN 1 ELSE n + 1 END, ' +
  'debut = CASE WHEN ?2 - debut >= ?3 THEN ?2 ELSE debut END RETURNING n, debut';

async function connexion(request, env, url, mdps) {
  if (!memeOrigine(request, url)) return refus();
  const formulaire = await lireFormulaire(request);
  if (!formulaire) return message(413, 'm_refuse', 'm_trop_longue');
  const mdp = formulaire.get('mdp') || '';
  const suite = destination(formulaire.get('suite'));
  const t = maintenant();
  const ip = prefixeIp(request.headers.get('cf-connecting-ip') || 'inconnue');
  const cles = LIMITES.map(l => ({ ...l, id: `${SITE.nom}|${l.cle(ip)}` }));
  const bloque = (l, debut) => {
    const attente = Math.max(1, debut + l.fenetre - t);
    return pageConnexion(429, suite, m => m.m_essais.replace('{n}', Math.ceil(attente / 60)),
      { 'retry-after': String(attente) });
  };

  let niveau = null;
  if (mdp && mdp.length <= 200) {
    const recu = await hmac(env, 'mdp|' + mdp);
    for (const [nom, attendu] of mdps)
      if (egal(recu, await hmac(env, 'mdp|' + attendu)) && !niveau) niveau = nom;
  }

  // Le mot de passe visiteur est public, s'en servir n'apprend rien : il entre toujours, sans rien compter ni
  // écrire. Pour tout le reste, une limite atteinte donne la même réponse que le mot de passe soit bon ou faux.
  if (niveau !== 'visiteur') {
    // Déjà bloqué : réponse sans rien écrire, pour qu'un flot de requêtes n'épuise pas les écritures de D1.
    const { results } = await env.DB.prepare('SELECT cle, n, debut FROM essais WHERE cle IN (?1, ?2)')
      .bind(...cles.map(l => l.id)).all();
    for (const l of cles) {
      const r = results.find(x => x.cle === l.id);
      if (r && r.n >= l.max && t - r.debut < l.fenetre) return bloque(l, r.debut);
    }
    // L'essai est compté AVANT de répondre : des requêtes simultanées ne passent pas la limite.
    await env.DB.prepare('DELETE FROM essais WHERE debut < ?1').bind(t - 86400).run();
    for (const l of cles) {
      const r = await env.DB.prepare(COMPTER).bind(l.id, t, l.fenetre).first();
      if (r.n > l.max) return bloque(l, r.debut);
    }
    if (!niveau) return pageConnexion(401, suite, m => m.m_incorrect);
    // Une réussite rend son essai, sans effacer les échecs.
    await env.DB.batch(cles.map(l => env.DB.prepare('UPDATE essais SET n = n - 1 WHERE cle = ?1 AND n > 0').bind(l.id)));
  }

  const echeance = t + duree(niveau);
  const jeton = `${niveau}.${echeance}.${await signature(env, niveau, echeance, mdps.get(niveau))}`;
  return rediriger(suite, { 'set-cookie': cookie(jeton, duree(niveau)) });
}

async function lireFormulaire(request) {
  if (Number(request.headers.get('content-length') || 0) > 100000) return null;
  const texte = await request.text();
  return texte.length > 100000 ? null : new URLSearchParams(texte);
}

const memeOrigine = (request, url) => request.headers.get('origin') === url.origin;

// ---------- visibilité ----------

const parDefaut = (c, niveau) => Boolean(Object.hasOwn(c.defaut, niveau) ? c.defaut[niveau] : c.defaut.visiteur);

// Un contenu sensible a sa propre clé : un réglage enregistré avant qu'il le devienne ne l'ouvre pas.
const cleReglage = c => (c.sensible ? c.id + '!' : c.id);

// Ce qui est coché pour un niveau : le réglage enregistré, sinon la valeur par défaut du manifeste.
async function coches(env, niveau) {
  const { results } = await env.DB.prepare('SELECT contenu, visible FROM reglages WHERE site = ?1 AND niveau = ?2')
    .bind(SITE.nom, niveau).all();
  const choix = new Map(results.map(r => [r.contenu, r.visible === 1]));
  return new Set(SITE.contenus
    .filter(c => (choix.has(cleReglage(c)) ? choix.get(cleReglage(c)) : parDefaut(c, niveau))).map(c => c.id));
}

// Ce qui est servi : l'administrateur voit tout ; un contenu rattaché à un autre (aperçu d'une carte) le suit.
async function visibles(env, niveau) {
  if (niveau === 'admin') return new Set(SITE.contenus.map(c => c.id));
  const oui = await coches(env, niveau);
  return new Set(SITE.contenus.filter(c => oui.has(c.id) && (!c.requiert || oui.has(c.requiert))).map(c => c.id));
}

// ---------- pages ----------

const adresse = chemin => '/c/' + chemin.split('/').map(encodeURIComponent).join('/');

async function accueil(env, session, langue) {
  const vus = await visibles(env, session.niveau);
  const parId = new Map(SITE.contenus.map(c => [c.id, c]));
  const blocs = [];
  for (const source of SITE.contenus) {
    const c = traduire(source, langue);
    if (!vus.has(c.id) || c.type === 'apercu' || c.type === 'donnees') continue;
    const bloc = { id: c.id, titre: c.titre, type: c.type, paragraphes: c.paragraphes || [], haut: c.haut,
      section: c.section };
    const elements = (c.elements || []).map((e, i) =>
      ({ href: adresse(e.chemin), nom: c.noms?.[i] ?? e.nom, portrait: !!e.portrait }));
    if (c.type === 'captures') bloc.images = elements;
    if (c.type === 'video') bloc[c.boucle ? 'boucles' : 'videos'] = elements;
    if (c.type === 'page') bloc.pages = { entrees: elements };
    if (c.type === 'fichiers') bloc.liste = { fichiers: elements };
    if (c.url) bloc.lien = { url: c.url, texte: c.texte || c.url, secondaire: c.secondaire,
      github: c.url.startsWith('https://github.com/') && !c.url.includes('/releases/download/') };
    if (c.etapes) bloc.guide = { etapes: c.etapes };
    if (c.apercu && vus.has(c.apercu))
      bloc.images = parId.get(c.apercu).elements.map(e => ({ href: adresse(e.chemin), nom: c.titre }));
    bloc.categorie = c.categorie;
    blocs.push(bloc);
  }
  const mention = SITE.traductions?.[langue] || SITE;
  const vue = { titre: SITE.titre, admin: session.niveau === 'admin', depot: SITE.depot, mention: mention.mention,
    mentionDetail: mention.mention_detail, blocs };
  if (SITE.hub) {
    // Les cartes sont rangées par catégorie ; une catégorie sans carte visible n'apparaît pas.
    const groupes = new Map();
    for (const b of blocs) {
      if (!groupes.has(b.categorie)) groupes.set(b.categorie, []);
      groupes.get(b.categorie).push(b);
    }
    vue.groupes = [...groupes].map(([nom, cartes]) => ({ nom, cartes }));
    return html(200, 'accueil', vue);
  }
  // Page d'un projet : la présentation (et ce qui est marqué « haut »), puis les liens, puis le reste dans l'ordre du
  // manifeste. Un titre pour la présentation, le reste et un lien suivi d'étapes ; `section` remplace ce titre et
  // n'est écrit qu'une fois pour des blocs qui se suivent.
  const rang = b => (b.type === 'texte' || b.haut ? 0 : b.type === 'lien' ? 1 : 2);
  blocs.sort((a, b) => rang(a) - rang(b));
  let precedent = '';
  for (const b of blocs) {
    const nom = b.section || (b.type === 'texte' || rang(b) === 2 || b.guide ? b.titre : '');
    b.entete = nom !== precedent ? nom : '';
    precedent = nom;
  }
  return html(200, 'projet', vue);
}

function pageConnexion(statut, suite, texte, entetes) {
  return html(statut, 'connexion', { titre: SITE.titre, suite: suite || '/', message: texte || '' }, entetes);
}

async function reglages(request, env, url, mdps, session, langue) {
  if (!session) return rediriger('/?suite=%2Freglages');
  if (session.niveau !== 'admin') return introuvable();
  const niveaux = [...mdps.keys()].filter(n => n !== 'admin');

  if (request.method === 'POST') {
    if (!memeOrigine(request, url)) return refus();
    const formulaire = await lireFormulaire(request);
    if (!formulaire) return message(413, 'm_refuse', 'm_trop_longue');
    // Seuls les écarts aux valeurs par défaut sont gardés dans la base.
    const ecarts = [];
    if (!formulaire.has('defaut'))
      for (const niveau of niveaux)
        for (const c of SITE.contenus) {
          const coche = formulaire.has(`v|${niveau}|${cleReglage(c)}`);
          if (coche !== parDefaut(c, niveau)) ecarts.push([niveau, cleReglage(c), coche ? 1 : 0]);
        }
    await env.DB.batch([
      env.DB.prepare('DELETE FROM reglages WHERE site = ?1 AND niveau IN (SELECT value FROM json_each(?2))')
        .bind(SITE.nom, JSON.stringify(niveaux)),
      env.DB.prepare('INSERT INTO reglages (site, niveau, contenu, visible, maj) SELECT ?1, ' +
        "json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]'), ?3 FROM json_each(?2)")
        .bind(SITE.nom, JSON.stringify(ecarts), maintenant()),
    ]);
    return rediriger('/reglages?ok=1');
  }

  const vus = new Map();
  for (const niveau of niveaux) vus.set(niveau, await coches(env, niveau));
  return html(200, 'reglages', {
    titre: SITE.titre,
    message: url.searchParams.has('ok') ? m => m.m_enregistres : '',
    aNiveaux: niveaux.length > 0,
    niveaux: niveaux.map(niveau => ({ niveau, nom: niveau === 'visiteur' ? MOTS[langue].m_invite : niveau })).map(({ niveau, nom }) => ({
      nom,
      cases: SITE.contenus.map(source => traduire(source, langue)).map(c => ({
        titre: c.titre,
        sensible: c.sensible || '',
        champ: `v|${niveau}|${cleReglage(c)}`,
        coche: vus.get(niveau).has(c.id),
        libelle: `${c.titre} – ${nom}`,
      })),
    })),
  });
}

// ---------- contenus ----------

const cheminSur = p => !/[\\%\x00-\x1f\x7f]/.test(p) &&
  p.split('/').every((s, i, a) => s !== '.' && s !== '..' && (s !== '' || i === a.length - 1));

async function contenu(request, env, ctx, url, session) {
  if (!session) return rediriger('/?suite=' + encodeURIComponent(url.pathname + url.search));
  let p;
  try { p = decodeURIComponent(url.pathname.slice(3)); } catch { return introuvable(); }
  if (!cheminSur(p)) return introuvable();
  const vus = await visibles(env, session.niveau);
  // Pour un même chemin, la première version visible est servie (données réelles, sinon version vide).
  const choisir = chemin => Object.hasOwn(SITE.fichiers, chemin) ? SITE.fichiers[chemin].find(f => vus.has(f.c)) : undefined;
  const dossier = p === '' || p.endsWith('/');
  const fichier = choisir(dossier ? p + 'index.html' : p);
  if (!fichier) {
    if (!dossier && choisir(p + '/index.html')) return rediriger(url.pathname + '/' + url.search);
    return introuvable();
  }
  return servir(request, env, ctx, url, fichier);
}

async function servir(request, env, ctx, url, f) {
  const etag = `"${f.e}"`;
  const entetes = new Headers({ ...ENTETES, 'content-type': f.t, etag, 'cache-control': 'private, no-cache' });
  if (f.d) entetes.set('content-disposition', `attachment; filename*=UTF-8''${encodeURIComponent(f.d)}`);
  const media = f.t.startsWith('video/') || f.t.startsWith('audio/');
  if (media) entetes.set('accept-ranges', 'bytes');
  if (request.headers.get('if-none-match') === etag) return new Response(null, { status: 304, headers: entetes });
  if (request.method === 'HEAD') {
    entetes.set('content-length', String(f.n));
    return new Response(null, { headers: entetes });
  }
  const source = await env.ASSETS.fetch(new URL('/f/' + f.a, url.origin));
  if (source.status !== 200) return introuvable();

  const plage = media && /^bytes=(\d*)-(\d*)$/.exec(request.headers.get('range') || '');
  const ifRange = request.headers.get('if-range');
  if (!plage || (!plage[1] && !plage[2]) || (ifRange && ifRange !== etag))
    return new Response(source.body, { headers: entetes });

  const taille = f.n;
  const debut = plage[1] ? Number(plage[1]) : Math.max(0, taille - Number(plage[2]));
  const fin = plage[1] && plage[2] ? Math.min(Number(plage[2]), taille - 1) : taille - 1;
  if (debut > fin || debut >= taille) {
    entetes.set('content-range', `bytes */${taille}`);
    return new Response(null, { status: 416, headers: entetes });
  }
  entetes.set('content-range', `bytes ${debut}-${fin}/${taille}`);
  return new Response(extrait(source.body, debut, fin, taille, ctx), { status: 206, headers: entetes });
}

// Octets debut à fin d'un fichier, sans le charger en entier. Le plan gratuit limite le temps de calcul : le moteur
// recopie le flux lui-même quand c'est possible, sinon la lecture se fait par gros blocs (les fichiers arrivent par
// morceaux de 4 Kio, les parcourir un à un coûte plus de 100 ms sur la vidéo).
function extrait(source, debut, fin, taille, ctx) {
  if (debut === 0 && fin === taille - 1) return source.pipeThrough(new FixedLengthStream(taille));
  const { readable, writable } = new FixedLengthStream(fin - debut + 1);
  ctx.waitUntil((async () => {
    const lecteur = source.getReader({ mode: 'byob' });
    let tampon = new ArrayBuffer(1 << 20);
    const lire = async reste => {
      const n = Math.min(reste, 1 << 20);
      const { value } = await lecteur.readAtLeast(n, new Uint8Array(tampon, 0, n));
      if (!value || !value.byteLength) throw new Error('fichier plus court que prévu');
      tampon = value.buffer;
      return value;
    };
    try {
      for (let reste = debut; reste > 0;) reste -= (await lire(reste)).byteLength;
      if (fin === taille - 1) {
        lecteur.releaseLock();
        await source.pipeTo(writable);
        return;
      }
      const ecrivain = writable.getWriter();
      for (let reste = fin - debut + 1; reste > 0;) {
        const v = await lire(reste);
        reste -= v.byteLength;
        await ecrivain.write(v.slice()); // copie : le tampon sert au bloc suivant
      }
      await ecrivain.close();
      await lecteur.cancel();
    } catch (e) { // lecteur parti (déplacement dans une vidéo)
      await writable.abort(e).catch(() => {});
      await lecteur.cancel().catch(() => {}); // sans effet si la main a déjà été passée à pipeTo
    }
  })());
  return readable;
}

// ---------- réponses et gabarits ----------

// La page est décrite ici et écrite par page(), une fois la langue connue. Dans « vue », une fonction reçoit les mots
// de cette langue.
const html = (statut, gabarit, vue, entetes = {}) => ({ statut, gabarit, vue, entetes });

function page({ statut, gabarit, vue, entetes }, langue) {
  const mots = MOTS[langue];
  const valeurs = Object.fromEntries(Object.entries(vue).map(([k, v]) => [k, typeof v === 'function' ? v(mots) : v]));
  const langues = LANGUES.map(code =>
    ({ code, nom: MOTS[code].m_nom, balise: MOTS[code].m_lang, actif: String(code === langue) }));
  return new Response(rendre(GABARITS[gabarit],
    { icone: SITE.icone, ...mots, aLangues: LANGUES.length > 1, langues, ...valeurs }), {
    status: statut,
    headers: {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': CSP,
      ...ENTETES, ...entetes,
    },
  });
}

// Titre et texte : des clés de MOTS.
function message(statut, titre, texte) {
  return html(statut, 'message', { titre: m => m[titre], message: m => m[texte] });
}

const introuvable = () => message(404, 'm_introuvable', 'm_page_introuvable');
const refus = () => message(403, 'm_refuse', 'm_refusee');

function rediriger(vers, entetes = {}) {
  return new Response(null, { status: 303, headers: { location: vers, 'cache-control': 'no-store', ...ENTETES, ...entetes } });
}

// Gabarits : {{nom}} (échappé), {{#nom}}…{{/nom}} (si présent, répété pour une liste), {{^nom}}…{{/nom}} (sinon).
function analyser(modele) {
  const racine = { enfants: [] };
  const pile = [racine];
  let i = 0;
  for (const m of modele.matchAll(/\{\{\s*([#^/]?)\s*([A-Za-z0-9_.]+)\s*\}\}/g)) {
    const haut = pile[pile.length - 1];
    haut.enfants.push(modele.slice(i, m.index));
    i = m.index + m[0].length;
    const [, signe, nom] = m;
    if (signe === '#' || signe === '^') {
      const noeud = { signe, nom, enfants: [] };
      haut.enfants.push(noeud);
      pile.push(noeud);
    } else if (signe === '/') {
      if (haut.nom !== nom) throw new Error('Gabarit mal fermé : ' + nom);
      pile.pop();
    } else haut.enfants.push({ nom });
  }
  if (pile.length !== 1) throw new Error('Gabarit non fermé : ' + pile[pile.length - 1].nom);
  racine.enfants.push(modele.slice(i));
  return racine.enfants;
}

const echapper = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

function chercher(pile, nom) {
  if (nom === '.') return pile[pile.length - 1];
  for (let i = pile.length - 1; i >= 0; i--)
    if (pile[i] !== null && typeof pile[i] === 'object' && Object.hasOwn(pile[i], nom)) return pile[i][nom];
  return undefined;
}

function afficher(noeuds, pile) {
  let sortie = '';
  for (const n of noeuds) {
    if (typeof n === 'string') { sortie += n; continue; }
    const v = chercher(pile, n.nom);
    const vide = !v || (Array.isArray(v) && v.length === 0);
    if (n.signe === '#') {
      if (!vide) for (const x of Array.isArray(v) ? v : [v]) sortie += afficher(n.enfants, [...pile, x]);
    } else if (n.signe === '^') {
      if (vide) sortie += afficher(n.enfants, pile);
    } else if (v !== undefined && v !== null) sortie += echapper(v);
  }
  return sortie;
}

function rendre(modele, vue) {
  return afficher(analyser(modele), [vue]);
}
