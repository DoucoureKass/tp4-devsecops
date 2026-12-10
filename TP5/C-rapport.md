# TP5 – Partie C : CVSS 4.0 et rapport de vulnérabilité

**Binôme :** Moustapha DIABY — Kassim DOUCOURE

## C1 – Calcul du score

| Métrique | Valeur | Justification |
| --- | --- | --- |
| Vecteur d'attaque (AV) | Réseau (N) | La route `/api/notes/{id}` est appelée à distance par Internet |
| Complexité (AC) | Faible (L) | Il suffit de changer l'id dans l'URL ; aucune protection à contourner |
| Prérequis d'attaque (AT) | Aucun (N) | Aucune condition particulière : les ids sont des entiers qui se suivent |
| Privilèges requis (PR) | Faibles (L) | Il faut un compte étudiant authentifié (hypothèse de l'énoncé) |
| Interaction utilisateur (UI) | Aucune (N) | La victime n'a rien à faire |
| Confidentialité, système vulnérable (VC) | Élevée (H) | Toutes les notes de tous les étudiants sont lisibles |
| Intégrité, système vulnérable (VI) | Aucune (N) | La route ne permet que la lecture |
| Disponibilité, système vulnérable (VA) | Aucune (N) | Le service n'est pas perturbé |
| Confidentialité, systèmes suivants (SC) | Aucune (N) | Pas d'accès à d'autres systèmes |
| Intégrité, systèmes suivants (SI) | Aucune (N) | Idem |
| Disponibilité, systèmes suivants (SA) | Aucune (N) | Idem |

**Vecteur :** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
**Score : 7.1 – Élevé** (CVSS-B, calculateur FIRST 4.0).

## C2 – Contexte de l'université

Deux éléments propres à l'université rendent la correction plus urgente :
1. **Les données sont personnelles et sensibles pour les étudiants** : les notes font partie du
   dossier scolaire (réputation, bourses, poursuite d'études) ; leur divulgation peut nuire
   durablement aux personnes concernées.
2. **La faille est déjà exploitée** : le journal du 3 décembre montre 20 notes de 7 étudiants lues
   en 5 minutes (partie B), avec des comptes étudiants faciles à obtenir par bourrage d'identifiants.

Métrique d'environnement à ajuster : **exigence de confidentialité CR:H** (Confidentiality
Requirement élevé). Avec la métrique de menace **E:A** (exploitation attestée), le vecteur complet
devient `…/E:A/CR:H` ; en CVSS 4.0 ces valeurs sont aussi les valeurs par défaut les plus
défavorables, donc le score reste à 7.1, mais il est désormais justifié par le contexte et non
supposé.

## C3 – Rapport de vulnérabilité

**Titre :** Lecture des notes de n'importe quel étudiant par changement d'identifiant (IDOR)

**Composant concerné :** API du fil rouge, route `GET /api/notes/{id}` (version vulnérable).

**Description :** la route renvoie la note demandée à tout utilisateur authentifié sans vérifier
qu'il en est le propriétaire. Un étudiant peut donc lire les notes de tous les autres en faisant
varier `{id}`.

**Reproduction (laboratoire, données fictives) :**
1. Se connecter avec le compte de test U0342 (`POST /api/login`).
2. Appeler `GET /api/notes/4410` (note de U0342) : 200, normal.
3. Appeler `GET /api/notes/4401` (note de U0187) : **200 et la note de U0187 est renvoyée**.
4. Répéter avec 4402, 4403… : toutes les notes sont lisibles.

**Preuve (extrait de `journal-incident.jsonl`, lignes 49 à 51) :**
```json
{"ts":"2026-12-03T10:08:05Z","evenement":"notes.lecture","ip":"203.0.113.45","utilisateur":"U0342","route":"/api/notes/4401","statut":200,"proprietaire":"U0187"}
{"ts":"2026-12-03T10:08:20Z","evenement":"notes.lecture","ip":"203.0.113.45","utilisateur":"U0342","route":"/api/notes/4402","statut":200,"proprietaire":"U0187"}
{"ts":"2026-12-03T10:08:35Z","evenement":"notes.lecture","ip":"203.0.113.45","utilisateur":"U0342","route":"/api/notes/4403","statut":200,"proprietaire":"U0187"}
```

**Impact :** atteinte à la confidentialité des notes de tous les étudiants ; exploitation constatée
le 3 décembre 2026 (20 notes, 7 étudiants). Pas d'atteinte à l'intégrité ni à la disponibilité.

**Score et vecteur :** 7.1 Élevé – `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`

**Correctif recommandé :** filtrer par propriétaire dans la requête
(`SELECT * FROM notes WHERE id = ? AND etudiant_id = ?`, avec l'identifiant de la session) et
répondre 404 si la note n'appartient pas à l'utilisateur ; journaliser `acces.refuse` dans ce cas.

**Test de non-régression :** l'étudiant A qui demande la note de l'étudiant B reçoit 404, et la
note de B n'apparaît pas dans la réponse ; l'étudiant A qui demande sa propre note reçoit 200.

## C4 – Calendrier de divulgation coordonnée

| Jour | Étape | Justification |
| --- | --- | --- |
| J0 | Signalement privé à l'éditeur et au responsable sécurité de l'université (rapport C3) | Canal confidentiel : la faille n'est pas encore corrigée |
| J+1 | Accusé de réception attendu de l'éditeur | Confirme la prise en charge ; relance si absence |
| J+7 au plus tard | Correctif déployé, avec le test de non-régression | Délai court car la faille est **activement exploitée** et le correctif est simple |
| J+30 | Publication d'un avis (sans données personnelles), une fois le correctif déployé | Laisse aux établissements le temps de mettre à jour ; plus court que les 90 jours habituels à cause de l'exploitation |
