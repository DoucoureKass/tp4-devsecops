import http from 'node:http';
import { createHmac, pbkdf2, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { creerJournal } from './journal.js';

const pbkdf2Async = promisify(pbkdf2);
const ITERATIONS = 600_000;
const TAILLE_MAX_CORPS = 10_000;

export async function hacherMotDePasse(mdp) {
  const sel = randomBytes(16);
  const hash = await pbkdf2Async(mdp, sel, ITERATIONS, 32, 'sha256');
  return `${sel.toString('hex')}$${hash.toString('hex')}`;
}

async function verifierMotDePasse(mdp, stocke) {
  const [sel, hash] = stocke.split('$');
  const attendu = Buffer.from(hash, 'hex');
  const calcule = await pbkdf2Async(mdp, Buffer.from(sel, 'hex'), ITERATIONS, attendu.length, 'sha256');
  return timingSafeEqual(calcule, attendu);
}

const egalConstant = (a, b) => {
  const A = Buffer.from(String(a));
  const B = Buffer.from(String(b));
  return A.length === B.length && timingSafeEqual(A, B);
};

/**
 * @param {object} options
 * @param {ReturnType<typeof creerJournal>} [options.journal]  journal injectable (tests)
 * @param {Array<{id: string, email: string, hash: string}>} options.utilisateurs
 * @param {Map<string, {montant: number, statut: string}>} options.paiements
 * @param {string} options.secretWebhook   secret partagé avec l'opérateur de paiement
 * @param {string} options.secretEmpreinte clé de l'empreinte des identifiants saisis
 * @param {Function} [options.confirmerPaiement]
 */
export async function creerApp({
  journal = creerJournal(),
  utilisateurs,
  paiements,
  secretWebhook,
  secretEmpreinte,
  confirmerPaiement = async (reference) => { paiements.get(reference).statut = 'PAYE'; },
}) {
  const hashFactice = await hacherMotDePasse(randomBytes(16).toString('hex'));

  // Empreinte courte de l'identifiant saisi : permet de relier les échecs d'un même compte
  // sans écrire l'adresse e-mail dans le journal.
  const empreinte = (identifiant) =>
    createHmac('sha256', secretEmpreinte).update(String(identifiant).trim().toLowerCase()).digest('hex').slice(0, 12);

  return http.createServer(async (req, res) => {
    const correlationId = randomUUID();
    const ip = req.socket.remoteAddress ?? '';
    const route = new URL(req.url, 'http://localhost').pathname;
    res.setHeader('X-Correlation-Id', correlationId);
    const repondre = (statut, corps) => {
      res.writeHead(statut, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(corps));
    };

    try {
      let corps = '';
      for await (const morceau of req) {
        corps += morceau;
        if (corps.length > TAILLE_MAX_CORPS) return repondre(413, { erreur: 'Requête trop volumineuse.' });
      }

      if (req.method === 'POST' && route === '/api/login') {
        let email = '';
        let motDePasse = '';
        try {
          ({ email = '', motDePasse = '' } = JSON.parse(corps));
        } catch { /* corps invalide : traité comme un échec de connexion */ }

        const utilisateur = utilisateurs.find((u) => u.email === String(email).trim().toLowerCase());
        const ok = await verifierMotDePasse(String(motDePasse), utilisateur?.hash ?? hashFactice);

        if (!utilisateur || !ok) {
          journal.avertissement('auth.echec', { ip, compte: empreinte(email), route, statut: 401, correlationId });
          return repondre(401, { erreur: 'Identifiants invalides.' });
        }

        journal.info('auth.succes', { ip, utilisateur: utilisateur.id, route, statut: 200, correlationId });
        return repondre(200, { jeton: randomBytes(32).toString('hex') });
      }

      if (req.method === 'POST' && route === '/api/paiements/webhook') {
        const signature = req.headers['x-signature'] ?? '';
        const attendue = createHmac('sha256', secretWebhook).update(corps).digest('hex');
        if (!egalConstant(signature, attendue)) {
          journal.avertissement('paiement.signature_invalide', { ip, route, statut: 401, correlationId });
          return repondre(401, { erreur: 'Signature invalide.' });
        }

        const { reference, montant } = JSON.parse(corps);
        const paiement = paiements.get(String(reference));
        if (!paiement || paiement.montant !== montant || paiement.statut !== 'EN_ATTENTE') {
          journal.avertissement('paiement.refuse', { ip, route, statut: 409, correlationId });
          return repondre(409, { erreur: 'Paiement non confirmé.' });
        }

        await confirmerPaiement(String(reference));
        journal.info('paiement.confirme', { ip, route, statut: 200, correlationId });
        return repondre(200, { ok: true });
      }

      return repondre(404, { erreur: 'Introuvable.' });
    } catch (e) {
      journal.erreur('erreur.interne', {
        ip, route, statut: 500, correlationId, detail: `${e.name}: ${e.message}`, pile: e.stack,
      });
      return repondre(500, { erreur: 'Erreur interne.', correlationId });
    }
  });
}
