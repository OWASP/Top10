# Référentiel des choix de traduction

Ce document consigne les choix terminologiques appliqués à la traduction française du Top 10 2025. Il permet de vérifier les formulations retenues lorsqu'une traduction littérale, la terminologie OWASP existante et l'usage technique français ne coïncident pas.

La référence historique est [`2017/fr/TRADUCTION.md`](../../../2017/fr/TRADUCTION.md), complétée par les formulations employées dans les documents français du Top 10 2017. La valeur de la colonne **Choix 2025** est la forme canonique utilisée dans les pages françaises de cette édition.

| Terme source | Formulation antérieure ou alternative | Choix 2025 | Motif |
| --- | --- | --- | --- |
| Broken Access Control | « Manque dans le contrôle d'accès » ; « contrôle d'accès défaillant » | **Contrôles d'accès défaillants** | Reprend le wording déjà présent dans l'index 2025 et la notion de contrôle au sens collectif. |
| Security Misconfiguration | « Configurations défaillantes » | **Mauvaise configuration de sécurité** | Formulation explicite et cohérente avec le titre historique A6:2017. |
| Software Supply Chain Failures | « Nomenclature logicielle » ; « chaîne logistique logicielle » | **Défaillances de la chaîne d'approvisionnement logicielle** | *Supply chain* désigne l'écosystème de dépendances, de compilation et de distribution ; « nomenclature » désigne plutôt un SBOM et ne couvre pas le risque. |
| Cryptographic Failures | « Erreurs cryptographiques » | **Défaillances cryptographiques** | « Défaillances » reste aligné avec les titres du Top 10 et couvre les erreurs, les absences de chiffrement et la gestion des clés. |
| Authentication Failures | « Authentification de mauvaise qualité » ; « authentification défaillante » | **Défaillances de l'authentification** | Le titre 2025 porte sur l'ensemble des mécanismes d'authentification, pas uniquement sur les mots de passe. |
| Software or Data Integrity Failures | « Manque d'intégrité des données ou du logiciel » | **Défaillances d'intégrité du logiciel ou des données** | « Défaillances » décrit la cause racine ; l'ordre suit le titre anglais 2025 et distingue cette catégorie de la chaîne d'approvisionnement. |
| Security Logging & Alerting Failures | « Journalisation et surveillance insuffisantes » | **Défaillances de la journalisation et des alertes de sécurité** | *Alerting* n'est pas seulement de la surveillance : il s'agit du déclenchement d'une action à partir d'un événement pertinent. |
| Mishandling of Exceptional Conditions | « Mauvaise gestion des exceptions » | **Mauvaise gestion des conditions exceptionnelles** | La catégorie inclut plus que les exceptions de code : erreurs logiques, états anormaux, échecs par ouverture et conditions inattendues. |
| Lack of Application Resilience | « Déni de service » ; « manque de résilience applicative » | **Manque de résilience des applications** | Le nom 2025 exprime la cause racine plutôt que le symptôme « déni de service ». |
| Memory Management Failures | — | **Défaillances de la gestion de la mémoire** | Forme nominale cohérente avec les autres catégories et suffisamment large pour couvrir les dépassements, fuites et utilisations après libération. |
| Exploitability | « Exploitation » | **Exploitabilité** | Terme technique précis pour la facilité avec laquelle une faiblesse peut être exploitée ; « exploitation » peut désigner l'action elle-même. |
| Incidence Rate | « Fréquence » (pour *prevalence* dans la version 2017) | **Taux d'incidence** | Le document 2025 définit explicitement l'incidence comme le pourcentage d'applications concernées, indépendamment du nombre d'occurrences. |
| Detectability | « Détection » | **Détectabilité** | Désigne la facilité de détecter une faiblesse, et non l'activité de détection. |
| Ranking movement | « from #3 to #5 » | **de la 3e à la 5e place** | La mention « place » apparaît une seule fois, après le second rang ; cette forme est plus naturelle que « de la 3e place à la 5e place ». |
| Technical Impact / Business Impact | « Impact technique / impact métier » | **Impact technique / impact métier** | Formulation historique conservée. |
| Security Weakness / Vulnerability | « Vulnérabilité » | **Faiblesse** pour une CWE ; **vulnérabilité** lorsque le texte parle d'une vulnérabilité exploitable | CWE signifie *Common Weakness Enumeration* ; « faiblesse » respecte cette distinction, tandis que « vulnérabilité » reste naturel pour les descriptions et scénarios. |
| Threat Agents / Attack Vectors | « Facteurs de menace / vecteurs d'attaque » | **Acteurs de la menace / vecteurs d'attaque** | *Threat agent* désigne l'acteur ou la source de la menace, pas un facteur abstrait. |
| Threat Modeling | « Modélisation des menaces » | **Modélisation des menaces** | Formulation déjà employée dans les ressources OWASP en français. |
| Security Logging / Monitoring / Alerting | « Journalisation / surveillance / alertes » | **Journalisation / surveillance / alertes** | Les trois fonctions sont conservées séparément lorsqu'elles apparaissent ensemble. |
| Failing Open / Failing Closed | « Échec par ouverture / échec par fermeture » | **Échec par ouverture / échec par fermeture** | Traduction explicite et symétrique ; « autoriser par défaut » et « refuser par défaut » sont utilisés dans les recommandations lorsque le contexte l'exige. |
| Secure by Design | « Sécurité dès la conception » | **Sécurité par la conception** | Formulation courte retenue dans les titres et les descriptions ; le sens est expliqué dans la page A06. |
| Security Champion | « Champion de sécurité » | **Référent sécurité** | Terme plus naturel en français pour une personne qui porte la sécurité au sein d'une équipe. |
| Software Bill of Materials (SBOM) | « Nomenclature logicielle » | **Software Bill of Materials (SBOM)** | Le sigle et le terme international sont conservés pour permettre la recherche et éviter de confondre le SBOM avec la chaîne d'approvisionnement. |
| Resilience | « Résilience » | **Résilience** | Terme technique consacré ; la catégorie X01 utilise « résilience des applications ». |
| Common Weakness Enumeration (CWE) | « Common Weakness Enumerations » conservé en anglais dans les versions précédentes | **CWE** dans le texte courant ; « énumération des faiblesses courantes » uniquement lors d'une définition | Les éditions précédentes utilisent surtout le sigle ou le nom anglais. Éviter des formulations lourdes comme « une des 40 énumérations des faiblesses courantes ». |
| Server-Side Request Forgery (SSRF) | **Falsification de requête côté serveur (SSRF)** en 2021 | **Falsification de requête côté serveur (SSRF)** | La formulation reprend directement le titre français A10:2021 ; le sigle SSRF et le nom anglais officiel sont conservés lorsqu'ils sont nécessaires à la recherche. |
| Vibe coding | — | **Vibe coding** | L'expression est conservée comme nom de pratique émergente, avec une explication en français et des guillemets au premier emploi. |

## Règles de cohérence

* Les sigles et noms techniques (OWASP, CWE, CVE, CVSS, NVD, API, CORS, CSRF, SSRF, JWT, MFA, SSO, SLO, TLS, HSTS, SBOM, CI/CD, SAST, DAST, IAST, RAG et MCP) sont conservés.
* Les noms de produits, normes, projets et ressources sont conservés dans leur forme officielle ; leur fonction peut être traduite dans le texte qui les accompagne.
* Les titres de CWE sont traduits, mais leur identifiant et leur lien MITRE sont inchangés.
* Les exemples de code, commandes, URL, noms de paramètres et valeurs de configuration restent inchangés.
* Les pourcentages et les scores numériques restent ceux de la source ; les nombres dans le texte courant utilisent la convention française lorsque cela améliore la lisibilité.
* Les nombres décimaux utilisent une virgule (`3,80`) et le signe de pourcentage est précédé d'une espace (`3,80 %`). Si la succession d'une virgule de phrase et d'une virgule décimale alourdit la lecture, la phrase est reformulée ; le point décimal anglais n'est pas introduit.

## Incohérences de la source à vérifier

Ces points ne relèvent pas d'un choix de traduction, mais les versions anglaises consultées ne sont pas entièrement cohérentes. Ils sont conservés dans les pages françaises afin de ne pas modifier silencieusement le contenu source.

* **A03 :** le paragraphe de contexte cite *CWE-477 - Use of Obsolete Function*, tandis que la liste des CWE associées cite *CWE-447 - Use of Obsolete Function*. La valeur et le lien MITRE corrects doivent être confirmés avant publication.
* **A05 / Introduction :** l'introduction générale parle de 38 CWE pour A05, alors que la page A05 et son tableau indiquent 37 CWE. La valeur de référence doit être confirmée.
* **A04 :** le paragraphe de contexte annonce trois CWE, mais énumère quatre identifiants (CWE-327, CWE-331, CWE-1241 et CWE-338). Le nombre ou la liste doit être confirmé.
* **X01 :** le tableau et le contexte annoncent 16 CWE, mais la liste publiée dans la source contient davantage d'éléments qui semblent provenir d'une autre catégorie. La liste complète doit être confirmée.

## Cohérence grammaticale et éditoriale

* Les versions françaises 2017 et 2021 emploient déjà **nous** pour la voix du projet et **vous** pour les conseils adressés à l'organisation ou au lecteur ; cette distinction est reconduite en 2025.
* Les recommandations destinées au lectorat utilisent **vous**, **votre** et **vos**.
* La description de la méthodologie et les décisions de l'équipe OWASP utilisent **nous**, **notre** et **nos** lorsqu'il s'agit bien de la voix des auteurs.
* Les accords des participes passés avec **avoir** et **être** ont été relus dans les pages françaises ; les corrections ponctuelles sont conservées dans des commits distincts par fichier.
