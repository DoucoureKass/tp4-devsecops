import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

const SECRET = 'secret-de-test-operateur';
const AWA = { login: 'awa', motDePasse: 'Soleil-Bamako-2026' };

export function testsTP3(creerApp) {
  let serveur, base;
  let temps = Date.now();
  const avancer = (ms) => { temps += ms; };

  before(async () => {
    serveur = creerApp({ secretPaiement: SECRET, horloge: () => temps });
    await new Promise((ok) => serveur.listen(0, '127.0.0.1', ok));
    base = `http://127.0.0.1:${serveur.address().port}`;
  });
  after(() => serveur.close());

  const login = (identifiants) => fetch(`${base}/login`, {
    method: 'POST',
    body: JSON.stringify(identifiants),
  });
  const cookieDe = (r) => (r.headers.get('set-cookie') ?? '').split(';')[0];
  const notes = (cookie) => fetch(`${base}/notes/1`, { headers: { cookie } });

  test('mot de passe : migré de MD5 vers PBKDF2 après connexion', async () => {
    assert.equal((await login(AWA)).status, 200);
    const ligne = serveur.db?.prepare("SELECT mdp FROM etudiants WHERE login = 'awa'").get();
    assert.ok(ligne, 'la base doit être accessible pour le test');
    assert.match(ligne.mdp, /^pbkdf2\$sha256\$\d+\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
  });

  test('mot de passe : la connexion marche encore après la migration', async () => {
    assert.equal((await login(AWA)).status, 200);
    assert.equal((await login({ login: 'awa', motDePasse: 'faux' })).status, 401);
  });

  test('session : cookie HttpOnly, Secure, SameSite et durée limitée', async () => {
    const entete = (await login(AWA)).headers.get('set-cookie') ?? '';
    assert.match(entete, /HttpOnly/);
    assert.match(entete, /Secure/);
    assert.match(entete, /SameSite=Strict/);
    assert.match(entete, /Max-Age=\d+/);
  });

  test('session : identifiant aléatoire et long', async () => {
    const sid = cookieDe(await login(AWA)).split('=')[1] ?? '';
    assert.ok(sid.length >= 32, `sid trop court : "${sid}"`);
  });

  test('session : expire côté serveur après 30 minutes', async () => {
    const cookie = cookieDe(await login(AWA));
    assert.equal((await notes(cookie)).status, 200);
    avancer(31 * 60 * 1000);
    assert.equal((await notes(cookie)).status, 401);
  });

  test('session : révoquée par la déconnexion', async () => {
    const cookie = cookieDe(await login(AWA));
    await fetch(`${base}/logout`, { method: 'POST', headers: { cookie } });
    assert.equal((await notes(cookie)).status, 401);
  });

  test('limitation : 6e tentative bloquée après 5 échecs, même avec le bon mot de passe', async () => {
    const moussa = { login: 'moussa', motDePasse: 'Fleuve-Niger-2026' };
    for (let i = 0; i < 5; i++) {
      await login({ login: 'moussa', motDePasse: `essai-${i}` });
    }
    assert.equal((await login(moussa)).status, 429);
    avancer(16 * 60 * 1000);
    assert.equal((await login(moussa)).status, 200);
  });

  test('paiement : notification sans signature refusée', async () => {
    const r = await fetch(`${base}/paiement/notification`, {
      method: 'POST',
      body: JSON.stringify({ reference: 'INS-001' }),
    });
    assert.equal(r.status, 401);
  });

  test('paiement : notification avec une fausse signature refusée', async () => {
    const corps = JSON.stringify({ reference: 'INS-001' });
    const fausse = createHmac('sha256', 'mauvais-secret').update(corps).digest('hex');
    const r = await fetch(`${base}/paiement/notification`, {
      method: 'POST',
      headers: { 'X-Signature': fausse },
      body: corps,
    });
    assert.equal(r.status, 401);
  });

  test('paiement : notification signée acceptée une seule fois', async () => {
    const corps = JSON.stringify({ reference: 'INS-001' });
    const signature = createHmac('sha256', SECRET).update(corps).digest('hex');
    const envoyer = () => fetch(`${base}/paiement/notification`, {
      method: 'POST',
      headers: { 'X-Signature': signature },
      body: corps,
    });
    assert.equal((await envoyer()).status, 200);
    assert.equal((await envoyer()).status, 409);
  });
}
