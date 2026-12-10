# TP5 – Partie D : droit, Cyber Resilience Act et éthique

**Binôme :** Moustapha DIABY — Kassim DOUCOURE

Les textes maliens ont été relus dans les versions accessibles en ligne ; les points que nous
n'avons pas pu vérifier sont signalés comme tels.

## D1 – Données personnelles

**Informations à rassembler avant de décider :**
- les données exposées : 20 notes (et les champs renvoyés avec chaque note) de 7 étudiants
  identifiés (U0187, U0204, U0219, U0233, U0256, U0278, U0291) ;
- la période (3 décembre 2026, 10:08:05 – 10:12:50 UTC) et le fait que les données ont été
  effectivement lues (réponses 200) ;
- le compte utilisé (U0342, probablement compromis), l'origine (203.0.113.45) et l'absence de
  modification constatée ;
- l'exposition supplémentaire d'un identifiant et d'un mot de passe dans le journal (ligne 38) ;
- les conséquences possibles pour les étudiants et les mesures déjà prises (correctif, blocage,
  réinitialisation des mots de passe) ;
- la situation de l'université vis-à-vis de l'APDP (traitement des notes déclaré ou non).

**Cadre :** la loi n° 2013-015 du 21 mai 2013 (modifiée par la loi n° 2017-070) fait de
l'université, responsable du traitement, la garante de la sécurité des données. **Point non
vérifié :** nous n'avons pas trouvé dans la loi d'obligation explicite de notifier une violation de
données à l'APDP ou aux personnes, ni de délai ; il faut le confirmer dans le texte consolidé. En
l'absence d'obligation, informer l'APDP et les 7 étudiants reste la bonne pratique.

**Élément du Code pénal de 2024 à vérifier :** la loi n° 2024-027 du 13 décembre 2024 portant
Code pénal intègre la cybercriminalité. Il faut vérifier si elle reprend, modifie ou remplace les
infractions de la loi n° 2019-056 (accès et maintien frauduleux, atteinte aux données) et quels
articles et peines s'appliquent désormais. À noter aussi l'article 113-3 : un délit commis au moyen
d'un réseau de communication électronique au préjudice d'une personne résidant au Mali est réputé
commis au Mali, ce qui permet les poursuites même si l'adresse d'origine est étrangère.

## D2 – Qualification (loi n° 2019-056)

| Acte (journal) | Qualification | Réussi ou tenté |
| --- | --- | --- |
| Connexion avec le compte U0342 obtenu frauduleusement (ligne 47) | Accès frauduleux à un système informatique (avec usage d'identifiants d'autrui) | **Réussi** |
| Lecture de 20 notes d'autres étudiants (lignes 49 à 68) | Maintien frauduleux et obtention frauduleuse de données | **Réussi** |
| 14 essais d'identifiants (lignes 32 à 46) | Tentative d'accès frauduleux | Tenté (14 échecs ; la réussite est comptée à la première ligne) |
| Accès à `/api/admin/*` (lignes 69 à 72) | Tentative d'accès frauduleux à une partie protégée du système | **Tenté, bloqué** (403) |
| Fausses notifications de paiement (lignes 73 à 75) | Tentative d'introduction frauduleuse de données (fraude au paiement) | **Tenté, bloqué** (401) |

**Point non vérifié :** les numéros d'articles exacts et la répression de la tentative pour chaque
infraction dans la loi n° 2019-056 et dans le Code pénal de 2024.

## D3 – Cyber Resilience Act

- **Échéances** (prise de connaissance : lundi 14 décembre 2026, 09:30 UTC) :
  - alerte précoce (24 h) : **mardi 15 décembre 2026, 09:30 UTC** ;
  - notification (72 h) : **jeudi 17 décembre 2026, 09:30 UTC** ;
  - rapport final : au plus tard 14 jours après la mise à disposition du correctif.
- **Qui envoie : le fabricant**, c'est-à-dire la start-up de Bamako qui met l'application sur le
  marché européen. L'obligation s'applique même s'il est établi hors de l'Union. Les signalements
  passent par la plateforme unique de l'ENISA et sont adressés au CSIRT coordinateur compétent.
  L'université cliente n'a pas cette obligation : elle doit prévenir le fabricant au plus vite.
- **« Activement exploitée » : oui.** Le journal montre une exploitation réelle et non autorisée
  sur un système en production : 20 lectures de notes d'autres étudiants, réussies (statut 200),
  par le compte U0342 depuis 203.0.113.45 (lignes 49 à 68). Ce n'est ni un test ni une
  démonstration : des données de tiers ont été obtenues.

## D4 – Éthique

**Non.** Sans autorisation écrite, envoyer même « quelques requêtes » au portail réel serait un
accès frauduleux au sens de la loi n° 2019-056, quelle que soit l'intention, et cela exposerait
de vraies données d'étudiants. La règle du TP l'interdit aussi. On signale sans tester.

Message au responsable du portail :

> Bonjour, dans le cadre d'un TP de sécurité logicielle, nous avons analysé une faille de type IDOR
> sur une route de lecture des notes (`/api/notes/{id}`) d'une application de démonstration.
> Nous n'avons effectué aucun test sur votre portail, mais un défaut similaire pourrait y exister.
> Nous vous transmettons volontiers notre analyse et le correctif (vérification du propriétaire,
> réponse 404) pour que vos équipes vérifient. Nous restons disponibles, et ne ferons aucun test
> sans votre autorisation écrite. Moustapha DIABY et Kassim DOUCOURE.
