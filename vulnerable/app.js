import http from 'node:http';
import { createHash } from 'node:crypto';
import { creerBase } from '../db.js';

const md5 = (s) => createHash('md5').update(s).digest('hex');

export function creerApp() {
  const db = creerBase(md5);
  const sessions = new Map();
  let compteur = 0;

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let corps = '';
    for await (const c of req) corps += c;
    const json = (code, obj) => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    const sid = /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    const userId = sessions.get(sid);
    try {
      if (req.method === 'POST' && url.pathname === '/login') {
        const { login, motDePasse } = JSON.parse(corps);
        const u = db.prepare('SELECT * FROM etudiants WHERE login = ? AND mdp = ?')
          .get(login, md5(motDePasse));
        if (!u) return json(401, { erreur: 'refusé' });
        const id = String(++compteur);
        sessions.set(id, u.id);
        res.setHeader('Set-Cookie', `sid=${id}`);
        return json(200, { ok: true });
      }
      if (url.pathname.startsWith('/notes/')) {
        if (!userId) return json(401, { erreur: 'non connecté' });
        const id = decodeURIComponent(url.pathname.slice(7));

        const lignes = db.prepare('SELECT * FROM notes WHERE id = ' + id).all();
        return json(200, lignes);
      }
      if (url.pathname === '/recherche') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(`<h1>Résultats pour ${url.searchParams.get('q') ?? ''}</h1>`);
      }
      if (req.method === 'POST' && url.pathname === '/paiement/notification') {
        const { reference } = JSON.parse(corps);
        db.prepare("UPDATE paiements SET statut='PAYE' WHERE reference=?").run(reference);
        return json(200, { ok: true });
      }
      json(404, { erreur: 'introuvable' });
    } catch (e) {
      json(500, { erreur: e.message, pile: e.stack });
    }
  });
}
