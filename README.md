# TP4 – Pipeline DevSecOps (GitHub Actions)

Pipeline : `.github/workflows/devsecops.yml`, lancé à chaque push.

```
1. Gitleaks (secrets)  ─┐
2. Semgrep (code)      ─┤
   Tests               ─┼──► 4. Trivy (image) ──► 5. ZAP (application en marche)
3. Trivy (dépendances) ─┘
```

## 1. Détection des secrets – Gitleaks

| Élément | Choix |
| --- | --- |
| Portée | Tout l'historique Git (`fetch-depth: 0`) |
| Configuration | `.gitleaks.toml` : règles par défaut + exception pour les faux identifiants de démonstration du TP |
| Blocage | Tout secret détecté |

Test : un faux jeton GitHub ajouté dans un commit fait échouer le job. Supprimer le fichier ne suffit pas, le secret reste dans l'historique : il faut révoquer le secret et nettoyer l'historique.

## 2. Analyse statique – Semgrep

Règles du projet (`.semgrep/regles.yml`) :

| Règle | Faille | CWE |
| --- | --- | --- |
| `sql-concatenee` | Requête SQL construite par concaténation | CWE-89 |
| `xss-html-non-echappe` | Donnée de la requête renvoyée sans échappement (analyse de flux) | CWE-79 |
| `hash-faible` | MD5 ou SHA-1 | CWE-328 |
| `aleatoire-non-cryptographique` | `Math.random()` | CWE-338 |
| `fuite-pile-erreur` | Pile d'erreur renvoyée au client | CWE-209 |

- Bloquant sur le code livré (`corrige/`, `serveur-corrige.js`, `db.js`).
- Sur le code fourni (`vulnerable/`), les règles détectent l'injection SQL, la XSS, MD5 et la fuite de pile.
- Règles communautaires `p/javascript` : rapport JSON, non bloquant.
- Exception justifiée : MD5 dans `corrige/app.js`, utilisé uniquement pour migrer les anciens mots de passe (`// nosemgrep`).

## 3. Dépendances, image et SBOM – Trivy

| Job | Analyse | Blocage |
| --- | --- | --- |
| `dependances` | Dépendances du projet (`trivy fs`) | Vulnérabilité HIGH/CRITICAL corrigeable |
| `image` | Image Docker de l'application | Vulnérabilité HIGH/CRITICAL corrigeable |

SBOM au format CycloneDX : `sbom-source.cdx.json` et `sbom-image.cdx.json` (artefacts du pipeline).

Image Docker : base `node:22-alpine`, `apk upgrade`, suppression de npm/yarn/corepack, utilisateur non-root `node`, seuls les fichiers d'exécution copiés.

## 4. Analyse dynamique – ZAP

Le job `dast` démarre l'image validée par Trivy et lance `zap-baseline.py`. Politique de blocage (`.zap/rules.tsv`) :

| Règles | Décision |
| --- | --- |
| CSP absente ou faible, anti-clickjacking, `X-Content-Type-Options`, cookie sans `HttpOnly`/`SameSite`, `X-Powered-By`, divulgation d'erreurs | FAIL (bloquant) |
| HSTS (HTTPS uniquement), horodatages, commentaires suspects | IGNORE |
| Autres règles | WARN (rapport) |

Correction apportée à l'application : en-têtes de sécurité sur toutes les réponses (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-*`, `Cache-Control`).

## Sécurité du pipeline

- Permissions du jeton limitées à la lecture (`contents: read`), `persist-credentials: false`.
- `trivy-action` épinglé sur une release immuable (`v0.36.0`), suite à la compromission des tags de cette action en mars 2026.
- Dependabot pour les mises à jour des actions et de l'image de base.
