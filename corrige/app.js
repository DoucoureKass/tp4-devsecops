import http from 'node:http';
import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';
import { creerBase } from '../db.js';

// MD5 conservé uniquement pour migrer les anciens mots de passe vers PBKDF2.
const md5 = (s) => createHash('md5').update(s).digest('hex'); // nosemgrep
const ITERATIONS = 600_000;

function hacherMotDePasse(mdp) {
  const sel = randomBytes(16);
  const hash = pbkdf2Sync(mdp, sel, ITERATIONS, 32, 'sha256');
  return `pbkdf2$sha256$${ITERATIONS}$${sel.toString('hex')}$${hash.toString('hex')}`;
}

function verifierMotDePasse(mdp, stocke) {
  if (/^[0-9a-f]{32}$/.test(stocke)) {
    const ok = timingSafeEqual(Buffer.from(md5(mdp), 'hex'), Buffer.from(stocke, 'hex'));
    return { ok, aRehacher: ok };
  }
  const [algo, digest, iter, sel, hash] = stocke.split('$');
  if (algo !== 'pbkdf2' || digest !== 'sha256') return { ok: false, aRehacher: false };
  const attendu = Buffer.from(hash, 'hex');
  const calcule = pbkdf2Sync(mdp, Buffer.from(sel, 'hex'), Number(iter), attendu.length, 'sha256');
  const ok = timingSafeEqual(calcule, attendu);
  return { ok, aRehacher: ok && Number(iter) < ITERATIONS };
}

const ENTETES_SECURITE = {
  'Content-Security-Policy':
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

const echapperHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));

export function creerApp({
  secretPaiement = process.env.MM_SECRET,
  dureeSessionMs = 30 * 60 * 1000,
  maxEchecs = 5,
  fenetreEchecsMs = 15 * 60 * 1000,
  horloge = () => Date.now(),
} = {}) {
  const db = creerBase(md5);
  const sessions = new Map();
  const echecs = new Map();

  const serveur = http.createServer(async (req, res) => {
    for (const [nom, valeur] of Object.entries(ENTETES_SECURITE)) res.setHeader(nom, valeur);
    const url = new URL(req.url, 'http://localhost');
    let corps = '';
    for await (const c of req) corps += c;
    const json = (code, obj, entetes = {}) => {
      res.writeHead(code, { 'Content-Type': 'application/json', ...entetes });
      res.end(JSON.stringify(obj));
    };

    const sid = /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    let session = sessions.get(sid);
    if (session && session.expireA <= horloge()) {
      sessions.delete(sid);
      session = undefined;
    }
    const userId = session?.userId;

    try {
      if (req.method === 'POST' && url.pathname === '/login') {
        const { login, motDePasse } = JSON.parse(corps);
        const cle = String(login);
        const maintenant = horloge();
        const recents = (echecs.get(cle) ?? []).filter((t) => maintenant - t < fenetreEchecsMs);
        if (recents.length >= maxEchecs) {
          const attente = Math.ceil((recents[0] + fenetreEchecsMs - maintenant) / 1000);
          return json(429, { erreur: 'trop de tentatives' }, { 'Retry-After': String(attente) });
        }

        const u = db.prepare('SELECT * FROM etudiants WHERE login = ?').get(cle);
        const { ok, aRehacher } = u
          ? verifierMotDePasse(String(motDePasse), u.mdp)
          : { ok: false, aRehacher: false };
        if (!ok) {
          recents.push(maintenant);
          echecs.set(cle, recents);
          return json(401, { erreur: 'identifiants incorrects' });
        }
        echecs.delete(cle);
        if (aRehacher) {
          db.prepare('UPDATE etudiants SET mdp = ? WHERE id = ?')
            .run(hacherMotDePasse(String(motDePasse)), u.id);
        }

        const id = randomBytes(32).toString('hex');
        sessions.set(id, { userId: u.id, expireA: horloge() + dureeSessionMs });
        res.setHeader('Set-Cookie',
          `sid=${id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${dureeSessionMs / 1000}`);
        return json(200, { ok: true });
      }

      if (req.method === 'POST' && url.pathname === '/logout') {
        sessions.delete(sid);
        res.setHeader('Set-Cookie', 'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
        return json(200, { ok: true });
      }

      if (url.pathname.startsWith('/notes/')) {
        if (!userId) return json(401, { erreur: 'non connecté' });
        const id = decodeURIComponent(url.pathname.slice(7));
        if (!/^\d+$/.test(id)) return json(400, { erreur: 'identifiant invalide' });
        const lignes = db.prepare('SELECT * FROM notes WHERE id = ? AND etudiant_id = ?')
          .all(Number(id), userId);
        if (lignes.length === 0) return json(404, { erreur: 'introuvable' });
        return json(200, lignes);
      }

      if (url.pathname === '/recherche') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        const q = echapperHtml(url.searchParams.get('q') ?? '');
        return res.end(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Recherche</title></head><body><h1>Résultats pour ${q}</h1></body></html>`);
      }

      if (req.method === 'POST' && url.pathname === '/paiement/notification') {
        const recue = String(req.headers['x-signature'] ?? '');
        const attendue = secretPaiement
          ? createHmac('sha256', secretPaiement).update(corps).digest('hex')
          : '';
        const signatureOk = attendue !== '' && recue.length === attendue.length &&
          timingSafeEqual(Buffer.from(recue), Buffer.from(attendue));
        if (!signatureOk) return json(401, { erreur: 'signature invalide' });

        const { reference } = JSON.parse(corps);
        const r = db.prepare(
          "UPDATE paiements SET statut='PAYE' WHERE reference=? AND statut='EN_ATTENTE'",
        ).run(String(reference));
        if (r.changes === 0) return json(409, { erreur: 'paiement inconnu ou déjà traité' });
        return json(200, { ok: true });
      }

      json(404, { erreur: 'introuvable' });
    } catch (e) {
      console.error(e);
      json(500, { erreur: 'erreur interne' });
    }
  });
  serveur.db = db;
  return serveur;
}
