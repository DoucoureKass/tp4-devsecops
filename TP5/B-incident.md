# TP5 – Partie B : enquête sur le journal

**Binôme :** Moustapha DIABY — Kassim DOUCOURE

> **Source du journal.** Le fichier `journal-incident.jsonl` n'ayant pas été distribué, nous avons
> constitué un journal fictif conforme à la description de l'énoncé : 88 lignes, 3 décembre 2026,
> heures UTC, adresses IP réservées à la documentation (RFC 5737), mêmes champs et mêmes noms
> d'événements. Il est fourni dans ce dossier ; les numéros de ligne cités ci-dessous y renvoient.
> Empreinte SHA-256 : `ae500e91cb9133656da903d62c6417a713656d798a8670ab0f85a4680528a7e0`.

## B1 – Repérer

Commandes utilisées :
```bash
jq -r '.ip' journal-incident.jsonl | sort | uniq -c | sort -rn
jq -r '[.ip, .evenement] | @tsv' journal-incident.jsonl | sort | uniq -c
```

| Adresse IP | Total | auth.succes | auth.echec | auth.tentative | notes.lecture | acces.refuse | paiement.signature_invalide |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **203.0.113.45** | **44** | 1 | **14** | 1 | **21** | **4** | **3** |
| 192.0.2.10 | 19 | 8 | 1 | 0 | 10 | 0 | 0 |
| 198.51.100.23 | 6 | 2 | 0 | 0 | 4 | 0 | 0 |
| 198.51.100.61 | 5 | 2 | 0 | 0 | 3 | 0 | 0 |
| 198.51.100.140 | 5 | 2 | 1 | 0 | 2 | 0 | 0 |
| 198.51.100.88 | 4 | 1 | 2 | 0 | 1 | 0 | 0 |
| 198.51.100.102 | 3 | 1 | 0 | 0 | 1 | 1 | 0 |
| 198.51.100.77 | 2 | 1 | 0 | 0 | 1 | 0 | 0 |

**203.0.113.45 se distingue** : la moitié du journal (44 lignes sur 88) en 13 minutes et demie,
14 échecs de connexion sur 14 comptes différents, 20 lectures de notes d'autres étudiants, des
tentatives sur l'administration et sur le webhook de paiement. 192.0.2.10 a aussi beaucoup de
lignes, mais ce sont 6 étudiants différents qui lisent chacun leurs propres notes : c'est
vraisemblablement la sortie réseau partagée du campus.

## B2 – Chronologie (adresse 203.0.113.45)

| Heure (UTC) | Événement | Preuve (lignes) |
| --- | --- | --- |
| 10:02:11 | **Début de l'activité** : premier échec de connexion | 32 |
| 10:02:11 → 10:06:18 | 14 échecs sur 14 comptes différents, un essai par compte toutes les 19 s | 32 à 37, 39 à 46 |
| 10:04:05 | Ligne de débogage contenant un identifiant et un mot de passe en clair | 38 |
| 10:06:58 | **Accès obtenu** : connexion réussie avec le compte **U0342** | 47 |
| 10:07:30 | Lecture de la note 4410, qui appartient bien à U0342 | 48 |
| 10:08:05 → 10:12:50 | **20 notes d'autres étudiants lues** (4401 à 4421), une toutes les 15 s, toutes en 200 | 49 à 68 |
| 10:13:30 → 10:14:20 | 4 tentatives sur `/api/admin/*` : **bloquées** (403) | 69 à 72 |
| 10:15:02 → 10:15:40 | 3 notifications de paiement à signature invalide : **bloquées** (401) | 73 à 75 |
| 10:15:40 | **Dernier événement** de cette adresse | 75 |

Compte utilisé : **U0342**. Ce compte a probablement été compromis (voir B3) : son titulaire n'est
pas forcément l'attaquant.

## B3 – Qualifier

- **Attaque sur l'authentification : bourrage d'identifiants (credential stuffing).** Une seule
  adresse essaie 14 comptes différents, une seule fois chacun, à intervalle régulier (automatisé),
  jusqu'à trouver un couple valide (U0342). Ce n'est pas une force brute sur un compte (un seul
  essai par compte). La ligne 38 montre un mot de passe propre au compte essayé (« Kankou2024! »
  pour k.traore) : l'attaquant utilise une liste de couples identifiant / mot de passe fuités
  ailleurs. Le verrouillage après 5 échecs par compte ne se déclenche jamais.
- **Vulnérabilité expliquant les lectures : IDOR** (référence directe non sécurisée à un objet,
  OWASP API1 « Broken Object Level Authorization », A01 « Broken Access Control »). Lignes 49 à 68 :
  `utilisateur` = U0342 alors que `proprietaire` est un autre étudiant, et `statut` = 200. Les
  identifiants 4401 → 4421 sont parcourus dans l'ordre : il suffit d'incrémenter l'id dans l'URL.

Exemple (ligne 49) :
```json
{"ts":"2026-12-03T10:08:05Z","evenement":"notes.lecture","ip":"203.0.113.45","utilisateur":"U0342","route":"/api/notes/4401","statut":200,"proprietaire":"U0187"}
```

## B4 – Mesurer l'impact

```bash
jq -r 'select(.evenement=="notes.lecture" and .utilisateur!=.proprietaire) | .proprietaire' journal-incident.jsonl | sort | uniq -c
```

| Étudiant | Notes lues |
| --- | --- |
| U0187 (l'étudiante qui a signalé) | 4 |
| U0204, U0219, U0233, U0256 | 3 chacun |
| U0278, U0291 | 2 chacun |
| **Total** | **20 notes, 7 étudiants** |

**Bloqué par les défenses en place :**
- les 4 accès à l'administration (contrôle du rôle, 403, lignes 69 à 72) ;
- les 3 fausses notifications de paiement (vérification de signature, 401, lignes 73 à 75) ;
- 14 des 15 essais de connexion (mots de passe incorrects).

**Non bloqué :** la connexion avec U0342 et les 20 lectures de notes. Aucune alerte n'a été
déclenchée.

## B5 – Détecter

| Règle | Condition | Seuil | Fenêtre | Déclenchement dans ce journal |
| --- | --- | --- | --- | --- |
| R1 – Bourrage d'identifiants | `auth.echec` depuis une même IP sur des `compte` différents | ≥ 5 comptes | 5 min | **10:03:27** (ligne 36) |
| R2 – Lecture de notes d'autrui | `notes.lecture` avec `utilisateur ≠ proprietaire` pour un même utilisateur | ≥ 3 | 10 min | 10:08:35 (ligne 51) |
| R3 – Sondage de l'administration | `acces.refuse` pour un même utilisateur | ≥ 3 | 10 min | 10:14:05 (ligne 71) |

**R1 aurait alerté en premier, à 10:03:27**, plus de trois minutes avant la connexion réussie
(10:06:58) et cinq minutes avant la première lecture illégitime. Bloquer l'adresse à ce moment-là
aurait évité toute la suite.

## B6 – Anomalie du journal

**Ligne 38** (`auth.tentative`) : elle contient en clair une adresse e-mail et un mot de passe
(`k.traore@etu.univ.ml / Kankou2024!`). C'est le défaut n° 1 de la partie A.

- **La ligne** : en conserver une copie scellée (horodatée, empreinte SHA-256, accès restreint)
  comme preuve, puis la supprimer des journaux d'exploitation, des sauvegardes et de l'outil de
  supervision ; corriger le code pour qu'elle ne soit plus jamais écrite.
- **Le compte concerné** (k.traore) : ce mot de passe a échoué ici (ligne 39), mais il provient
  sans doute d'une fuite et peut être valable ailleurs. Prévenir l'étudiant, lui demander de
  changer ce mot de passe partout où il l'utilise, surveiller son compte.

## B7 – Plan d'action (première heure)

| Phase | Actions concrètes |
| --- | --- |
| Détecter et qualifier | Confirmer l'incident à partir du journal (lignes 32 à 75) ; ouvrir une fiche d'incident (heure, responsable) ; prévenir le responsable sécurité et le délégué à la protection des données |
| Contenir | Bloquer 203.0.113.45 ; désactiver le compte U0342 et révoquer ses sessions ; activer la règle R1 et une limite de connexions par IP |
| Éradiquer et rétablir | Corriger l'IDOR (`WHERE id = ? AND etudiant_id = ?`, 404 sinon) et déployer avec le test de non-régression ; supprimer la journalisation des mots de passe ; réinitialiser le mot de passe de U0342 et de k.traore ; vérifier que les notes n'ont pas été modifiées |
| Tirer les leçons | Ajouter les règles R1 à R3 à la supervision ; double authentification ; contrôle de propriété sur toutes les routes ; retour d'expérience sous 2 semaines |

**Conservation des preuves** : copie du journal brut avant toute action, empreinte SHA-256
enregistrée, stockage en lecture seule à accès restreint, registre de qui a manipulé la preuve
et quand (chaîne de possession), horloges en UTC. On travaille ensuite sur une copie.
