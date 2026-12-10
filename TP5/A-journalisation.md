# TP5 – Partie A : auditer et corriger la journalisation

**Binôme :** Moustapha DIABY — Kassim DOUCOURE

Le code fourni est en ASP.NET Core ; notre fil rouge est en Node.js. La correction est donc écrite
en Node.js (`A-code/`), avec les mêmes règles : journal structuré (une ligne JSON par événement,
mêmes champs que `journal-incident.jsonl`) et journal injectable dans les tests (équivalent de `FakeLogger<T>`).

## A1 – Défauts relevés

| # | Ligne concernée | Défaut | Risque | Principe violé |
| --- | --- | --- | --- | --- |
| 1 | `log.LogInformation("Tentative de connexion : " + dto.Email + " / " + dto.MotDePasse)` | Mot de passe écrit en clair dans le journal | Toute personne qui lit les journaux (admin, sauvegarde, outil de supervision) récupère les mots de passe | Pas de donnée sensible dans les journaux |
| 2 | Même ligne | Adresse e-mail écrite à chaque tentative | Donnée personnelle conservée sans nécessité | Minimisation des données |
| 3 | Même ligne, et `"Webhook reçu : " + corps` | Concaténation au lieu d'un gabarit structuré | Injection de journal (un retour à la ligne dans l'e-mail crée une fausse ligne) ; journal impossible à filtrer par champ | Journal structuré et non falsifiable |
| 4 | `Results.NotFound("Utilisateur inconnu : " + dto.Email)` | Réponse différente quand le compte n'existe pas (404) | Énumération des comptes : l'attaquant sait quelles adresses existent | Réponses neutres et identiques |
| 5 | `Results.Problem("Mot de passe incorrect pour " + dto.Email)` | Message trop bavard, statut 500 pour une erreur de l'utilisateur, e-mail renvoyé | Confirme que le compte existe ; fausse les alertes sur les erreurs serveur | Messages d'erreur génériques |
| 6 | Branches d'échec de `/api/login` | Échec et succès de connexion non journalisés comme événements de sécurité (`auth.echec`, `auth.succes`), sans IP | Une attaque par force brute ou par bourrage d'identifiants passe inaperçue | Journaliser les événements de sécurité |
| 7 | `log.LogInformation("Webhook reçu : " + corps)` | Corps complet du paiement écrit dans le journal | Données financières dans les journaux, avant même la vérification de la signature | Pas de donnée sensible dans les journaux |
| 8 | `if (!SignatureValide(...)) { // à traiter plus tard }` | Signature invalide : le traitement continue | N'importe qui peut confirmer un paiement sans payer | Échec fermé (refus par défaut) |
| 9 | Même bloc | Signature invalide non journalisée (`paiement.signature_invalide`) | Tentatives de fraude invisibles, aucune alerte possible | Journaliser les événements de sécurité |
| 10 | `return Results.Problem(ex.ToString())` | Pile d'exception complète renvoyée au client | Fuite d'informations internes (chemins, classes, requêtes SQL) | Messages d'erreur génériques |
| 11 | Bloc `catch` | Exception non journalisée côté serveur, sans identifiant de corrélation | Impossible d'enquêter ou de relier l'erreur vue par le client à l'événement serveur | Traçabilité |
| 12 | `JsonSerializer.Deserialize<PaiementDto>(corps)!` | Contenu non validé (référence, montant), `!` masque un `null` | Paiement confirmé avec un montant arbitraire ; exception non maîtrisée | Validation des entrées |

## A2 – Corrections (`A-code/app.js`, `A-code/journal.js`)

| Exigence | Mise en œuvre |
| --- | --- |
| Gabarits structurés | `journal.avertissement('auth.echec', { ip, compte, route, statut, correlationId })` : une ligne JSON par événement, champs séparés |
| Événement à chaque issue | `auth.echec`, `auth.succes`, `paiement.signature_invalide`, `paiement.refuse`, `paiement.confirme`, `erreur.interne` |
| Aucune donnée sensible | Ni mot de passe, ni jeton, ni corps de paiement, ni e-mail. Le champ `compte` est une empreinte HMAC-SHA256 tronquée de l'identifiant saisi : on peut relier les échecs d'un même compte sans connaître l'adresse |
| Réponses neutres | Compte inconnu ou mauvais mot de passe : `401 {"erreur":"Identifiants invalides."}` dans les deux cas ; un hash factice est vérifié pour un compte inconnu, pour que le temps de réponse soit le même |
| Échec fermé | Signature invalide : `401` et arrêt immédiat ; comparaison en temps constant ; référence, montant et statut du paiement vérifiés avant confirmation |
| Exceptions | Journalisées côté serveur (`erreur.interne`, détail et pile) avec un `correlationId` ; le client reçoit seulement `{"erreur":"Erreur interne.","correlationId":"…"}` |

## A3 – Tests (`A-code/tests/journalisation.test.js`)

Lancement : `cd A-code && npm test` (Node.js 22 ou plus, aucune dépendance).

| Test | Vérification | Résultat |
| --- | --- | --- |
| 1 | Après une connexion refusée, aucune ligne du journal ne contient le mot de passe envoyé (ni l'e-mail) ; l'événement `auth.echec` est présent | Réussi |
| 2 | Compte inconnu et mauvais mot de passe : même statut (401) et même corps de réponse | Réussi |
| 3 | Webhook à signature invalide : 401, `paiement.signature_invalide` journalisé, paiement resté `EN_ATTENTE`, corps non journalisé | Réussi |
| 4 (en plus) | Exception : journalisée avec un `correlationId` identique à celui renvoyé au client, sans pile dans la réponse | Réussi |
