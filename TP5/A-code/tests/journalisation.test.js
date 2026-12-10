import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { creerApp, hacherMotDePasse } from '../app.js';
import { creerJournal } from '../journal.js';

const SECRET_WEBHOOK = 'secret-webhook-de-test';
const MOT_DE_PASSE = 'Soleil-Bamako-2026';

// Équivalent de FakeLogger : le journal écrit dans un tableau que les tests lisent.
const lignes = [];
const journal = creerJournal((ligne) => lignes.push(ligne));
const evenements = () => lignes.map((l) => JSON.parse(l));

const paiements = new Map();
let serveur;
let base;

before(async () => {
  serveur = await creerApp({
    journal,
    utilisateurs: [{ id: 'U0187', email: 'awa@univ.ml', hash: await hacherMotDePasse(MOT_DE_PASSE) }],
    paiements,
    secretWebhook: SECRET_WEBHOOK,
    secretEmpreinte: 'secret-empreinte-de-test',
  });
  await new Promise((ok) => serveur.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${serveur.address().port}`;
});
after(() => serveur.close());
beforeEach(() => {
  lignes.length = 0;
  paiements.clear();
  paiements.set('PAY-001', { montant: 150000, statut: 'EN_ATTENTE' });
});

const connexion = (email, motDePasse) => fetch(`${base}/api/login`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email, motDePasse }),
});

test('1. après une connexion refusée, aucun message journalisé ne contient le mot de passe envoyé', async () => {
  const essai = 'MotDePasseSecret-Essai-42';
  const r = await connexion('awa@univ.ml', essai);
  assert.equal(r.status, 401);

  assert.ok(lignes.length > 0, 'l\'échec doit être journalisé');
  for (const ligne of lignes) {
    assert.ok(!ligne.includes(essai), 'mot de passe présent dans le journal');
    assert.ok(!ligne.includes('awa@univ.ml'), 'adresse e-mail présente dans le journal');
  }
  const [evt] = evenements();
  assert.equal(evt.evenement, 'auth.echec');
  assert.match(evt.compte, /^[0-9a-f]{12}$/);
});

test('2. compte inconnu et mauvais mot de passe : même statut et même corps de réponse', async () => {
  const inconnu = await connexion('personne@univ.ml', 'peu-importe');
  const mauvais = await connexion('awa@univ.ml', 'mauvais-mot-de-passe');

  assert.equal(inconnu.status, 401);
  assert.equal(mauvais.status, inconnu.status);
  assert.equal(await mauvais.text(), await inconnu.text());
  assert.deepEqual(evenements().map((e) => e.evenement), ['auth.echec', 'auth.echec']);
});

test('3. webhook à signature invalide : 401, paiement.signature_invalide journalisé, aucun paiement confirmé', async () => {
  const corps = JSON.stringify({ reference: 'PAY-001', montant: 150000 });
  const fausse = createHmac('sha256', 'mauvais-secret').update(corps).digest('hex');
  const r = await fetch(`${base}/api/paiements/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Signature': fausse },
    body: corps,
  });

  assert.equal(r.status, 401);
  assert.equal(paiements.get('PAY-001').statut, 'EN_ATTENTE');
  assert.deepEqual(evenements().map((e) => e.evenement), ['paiement.signature_invalide']);
  assert.ok(!lignes.some((l) => l.includes('PAY-001')), 'le corps du paiement ne doit pas être journalisé');
});

test('4. une exception est journalisée avec un identifiant de corrélation, sans détail pour le client', async () => {
  const lignesErreur = [];
  const serveurErreur = await creerApp({
    journal: creerJournal((l) => lignesErreur.push(l)),
    utilisateurs: [],
    paiements,
    secretWebhook: SECRET_WEBHOOK,
    secretEmpreinte: 'x',
    confirmerPaiement: async () => { throw new Error('base de données indisponible'); },
  });
  await new Promise((ok) => serveurErreur.listen(0, '127.0.0.1', ok));
  const corps = JSON.stringify({ reference: 'PAY-001', montant: 150000 });
  const r = await fetch(`http://127.0.0.1:${serveurErreur.address().port}/api/paiements/webhook`, {
    method: 'POST',
    headers: { 'X-Signature': createHmac('sha256', SECRET_WEBHOOK).update(corps).digest('hex') },
    body: corps,
  });
  serveurErreur.close();

  const reponse = await r.json();
  assert.equal(r.status, 500);
  assert.deepEqual(Object.keys(reponse).sort(), ['correlationId', 'erreur']);
  const erreur = JSON.parse(lignesErreur.at(-1));
  assert.equal(erreur.evenement, 'erreur.interne');
  assert.equal(erreur.correlationId, reponse.correlationId);
  assert.match(erreur.detail, /base de données indisponible/);
});
