# A03:2025 Défaillances de la chaîne d'approvisionnement logicielle ![icône](../assets/TOP_10_Icons_Final_Vulnerable_Outdated_Components.png){: style="height:80px;width:80px" align="right"}

## Contexte

Cette catégorie est arrivée en tête de l'enquête communautaire du Top 10 : exactement 50 % des répondants l'ont classée en première position. Depuis son apparition initiale dans le Top 10 2013 sous le nom « A9 – Utilisation de composants présentant des vulnérabilités connues », le risque s'est élargi pour inclure toutes les défaillances de la chaîne d'approvisionnement, et pas seulement celles liées à des vulnérabilités connues. Malgré ce périmètre élargi, les défaillances de la chaîne d'approvisionnement restent difficiles à identifier : seuls 11 identifiants d'expositions et de vulnérabilités communes (CVE) sont associés aux CWE correspondantes. En revanche, lorsqu'elle est testée et déclarée dans les données communiquées, cette catégorie présente le taux d'incidence moyen le plus élevé, avec 5,19 %. Les CWE pertinentes sont *CWE-477 : Utilisation d'une fonction obsolète*, *CWE-1104 : Utilisation de composants tiers non maintenus*, *CWE-1329 : Dépendance à un composant qui ne peut pas être mis à jour* et *CWE-1395 : Dépendance à un composant tiers vulnérable*.

## Tableau des scores

<table>
  <tr>
   <td>CWE associées
   </td>
   <td>Taux d'incidence maximal
   </td>
   <td>Taux d'incidence moyen
   </td>
   <td>Couverture maximale
   </td>
   <td>Couverture moyenne
   </td>
   <td>Exploitabilité moyenne pondérée
   </td>
   <td>Impact moyen pondéré
   </td>
   <td>Total des occurrences
   </td>
   <td>Total des CVE
   </td>
  </tr>
  <tr>
   <td>6
   </td>
   <td>9.56%
   </td>
   <td>5.72%
   </td>
   <td>65.42%
   </td>
   <td>27.47%
   </td>
   <td>8.17
   </td>
   <td>5.23
   </td>
   <td>215,248
   </td>
   <td>11
   </td>
  </tr>
</table>

## Description

Les défaillances de la chaîne d'approvisionnement logicielle sont des ruptures ou d'autres compromissions du processus de construction, de distribution ou de mise à jour des logiciels. Elles sont souvent causées par des vulnérabilités ou des modifications malveillantes du code, des outils ou d'autres dépendances tierces dont le système dépend.

Vous êtes probablement vulnérable si :

* vous ne suivez pas attentivement les versions de tous les composants que vous utilisez, côté client comme côté serveur. Cela inclut les composants que vous utilisez directement ainsi que les dépendances imbriquées (transitives) ;
* le logiciel est vulnérable, n'est plus pris en charge ou n'est pas à jour. Cela concerne le système d'exploitation, le serveur web ou d'application, le système de gestion de base de données (SGBD), les applications, les API et tous les composants, environnements d'exécution et bibliothèques ;
* vous n'effectuez pas régulièrement d'analyse des vulnérabilités et ne vous abonnez pas aux bulletins de sécurité relatifs aux composants utilisés ;
* vous ne disposez pas d'un processus de gestion des changements ou d'un suivi des changements dans votre chaîne d'approvisionnement, notamment le suivi des IDE, de leurs extensions et de leurs mises à jour, des changements dans le dépôt de code de votre organisation, des environnements isolés, des dépôts d'images et de bibliothèques, de la manière dont les artefacts sont créés et stockés, etc. Chaque partie de votre chaîne d'approvisionnement doit être documentée, en particulier les changements ;
* vous n'avez pas renforcé chaque partie de votre chaîne d'approvisionnement, en accordant une attention particulière au contrôle d'accès et à l'application du principe du moindre privilège ;
* les systèmes de votre chaîne d'approvisionnement ne séparent pas les responsabilités. Une seule personne ne devrait pas pouvoir écrire du code et le promouvoir jusqu'en production sans supervision d'une autre personne ;
* des composants provenant de sources non fiables, quelle que soit la partie de la pile technologique concernée, sont utilisés dans les environnements de production ou peuvent les affecter ;
* vous ne corrigez pas ou ne mettez pas à niveau la plateforme sous-jacente, les frameworks et les dépendances de manière opportune et fondée sur le risque. Cela se produit souvent dans les environnements où l'application des correctifs est une tâche mensuelle ou trimestrielle soumise au contrôle des changements, laissant les organisations exposées inutilement pendant plusieurs jours ou plusieurs mois avant la correction des vulnérabilités ;
* les développeurs logiciels ne testent pas la compatibilité des bibliothèques mises à jour, mises à niveau ou corrigées ;
* vous ne sécurisez pas les configurations de chaque partie de votre système (voir [A02:2025 - Mauvaise configuration de sécurité](A02_2025-Security_Misconfiguration.md)) ;
* votre pipeline CI/CD est moins sécurisé que les systèmes qu'il construit et déploie, en particulier s'il est complexe.

## Comment s'en prémunir

Un processus de gestion des correctifs doit être en place afin de :

* générer et gérer de manière centralisée le Software Bill of Materials (SBOM) de l'ensemble de vos logiciels ;
* suivre non seulement vos dépendances directes, mais aussi leurs dépendances (transitives), et ainsi de suite ;
* réduire la surface d'attaque en supprimant les dépendances, fonctionnalités, composants, fichiers et documentations inutilisés ou superflus ;
* inventorier en continu les versions des composants côté client et côté serveur (par exemple frameworks et bibliothèques), ainsi que leurs dépendances, à l'aide d'outils tels qu'OWASP Dependency-Track, OWASP Dependency-Check, retire.js, etc. ;
* surveiller en continu des sources telles que les expositions et vulnérabilités communes (CVE), la National Vulnerability Database (NVD) et les [Open Source Vulnerabilities (OSV)](https://osv.dev/) pour détecter les vulnérabilités des composants utilisés. Utiliser l'analyse de composition logicielle, des outils de chaîne d'approvisionnement logicielle ou des outils SBOM dédiés à la sécurité pour automatiser le processus. S'abonner aux alertes relatives aux vulnérabilités des composants utilisés ;
* obtenir les composants uniquement auprès de sources officielles et fiables, via des liens sécurisés. Préférer les paquets signés afin de réduire le risque d'inclure un composant modifié et malveillant (voir [A08:2025 - Défaillances d'intégrité du logiciel ou des données](A08_2025-Software_or_Data_Integrity_Failures.md)) ;
* choisir délibérément la version utilisée d'une dépendance et ne la mettre à niveau que lorsque cela est nécessaire ;
* surveiller les bibliothèques et composants qui ne sont plus maintenus ou pour lesquels aucun correctif de sécurité n'est créé pour les anciennes versions. Si l'application de correctifs est impossible, envisager une migration vers une solution de remplacement. Si cela est impossible, envisager de déployer un correctif virtuel pour surveiller, détecter ou protéger contre le problème découvert ;
* mettre régulièrement à jour la CI/CD, les IDE et tous les autres outils destinés aux développeurs ;
* éviter de déployer les mises à jour sur tous les systèmes simultanément. Utiliser des déploiements progressifs ou canary afin de limiter l'exposition en cas de compromission d'un fournisseur de confiance.

Un processus de gestion des changements ou un système de suivi doit être en place pour suivre les changements apportés aux éléments suivants :

* paramètres CI/CD (tous les outils de construction et pipelines) ;
* dépôts de code ;
* zones d'environnement isolé ;
* IDE des développeurs ;
* outils SBOM et artefacts créés ;
* systèmes de journalisation et journaux ;
* intégrations tierces, telles que les SaaS ;
* dépôts d'artefacts ;
* registres de conteneurs.

Renforcez les systèmes suivants, notamment en activant l'authentification multifacteur et en verrouillant la gestion des identités et des accès (IAM) :

* votre dépôt de code (notamment en n'y enregistrant pas de secrets, en protégeant les branches et les sauvegardes) ;
* les postes de travail des développeurs (correctifs réguliers, MFA, surveillance, etc.) ;
* votre serveur de compilation et votre CI/CD (séparation des responsabilités, contrôle d'accès, compilations signées, secrets limités à l'environnement, journaux infalsifiables, etc.) ;
* vos artefacts (garantir leur intégrité par la provenance, la signature et l'horodatage, promouvoir les artefacts plutôt que les reconstruire pour chaque environnement, garantir l'immutabilité des compilations) ;
* l'infrastructure as code (gérée comme tout autre code, notamment au moyen de pull requests et du contrôle de version).

Chaque organisation doit disposer d'un plan permanent de surveillance, de triage et d'application des mises à jour ou des changements de configuration pendant toute la durée de vie de l'application ou du portefeuille.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** un fournisseur de confiance est compromis par un logiciel malveillant, ce qui entraîne la compromission de vos systèmes informatiques lors de leur mise à niveau. L'exemple le plus célèbre est probablement :

* la compromission de SolarWinds en 2019, qui a entraîné la compromission d'environ 18 000 organisations. [https://www.npr.org/2021/04/16/985439655/a-worst-nightmare-cyberattack-the-untold-story-of-the-solarwinds-hack](https://www.npr.org/2021/04/16/985439655/a-worst-nightmare-cyberattack-the-untold-story-of-the-solarwinds-hack)

**Scénario n° 2 :** un fournisseur de confiance est compromis de manière à ne se comporter malicieusement que dans une condition particulière.

* le vol de 1,5 milliard de dollars chez Bybit en 2025 a été causé par [une attaque de la chaîne d'approvisionnement du logiciel de portefeuille](https://www.sygnia.co/blog/sygnia-investigation-bybit-hack/) qui ne s'exécutait que lorsque le portefeuille cible était utilisé.

**Scénario n° 3 :** l'[attaque de la chaîne d'approvisionnement `Shai-Hulud`](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) en 2025 a été le premier ver npm auto-propagatif à réussir. Les attaques ont introduit des versions malveillantes de paquets populaires, qui utilisaient un script post-installation pour collecter et exfiltrer des données sensibles vers des dépôts GitHub publics. Le logiciel malveillant détectait également les jetons npm dans l'environnement de la victime et les utilisait automatiquement pour publier des versions malveillantes de tout paquet accessible. Le ver a atteint plus de 500 versions de paquets avant d'être neutralisé par npm. Cette attaque de la chaîne d'approvisionnement était avancée, se propageait rapidement et causait d'importants dommages ; en ciblant les machines des développeurs, elle a démontré que les développeurs eux-mêmes sont désormais des cibles privilégiées des attaques de la chaîne d'approvisionnement.

**Scénario n° 4 :** les composants s'exécutent généralement avec les mêmes privilèges que l'application elle-même ; les failles de n'importe quel composant peuvent donc avoir de graves conséquences. Ces failles peuvent être accidentelles (par exemple une erreur de programmation) ou intentionnelles (par exemple une porte dérobée dans un composant). Voici quelques exemples de vulnérabilités exploitables découvertes dans des composants :

* CVE-2017-5638, une vulnérabilité d'exécution de code à distance de Struts 2 permettant d'exécuter du code arbitraire sur le serveur, a été mise en cause dans d'importantes compromissions ;
* CVE-2021-44228 (« Log4Shell »), une vulnérabilité zero-day d'exécution de code à distance dans Apache Log4j, a été mise en cause dans des campagnes de rançongiciel, de cryptominage et d'autres attaques.

## Références

* [OWASP Application Security Verification Standard : V15 Codage et architecture sécurisés](https://owasp.org/www-project-application-security-verification-standard/)
* [Série d'aide-mémoire OWASP : graphe des dépendances et SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html)
* [Série d'aide-mémoire OWASP : gestion des dépendances vulnérables](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)
* [OWASP Dependency-Track](https://owasp.org/www-project-dependency-track/)
* [OWASP CycloneDX](https://owasp.org/www-project-cyclonedx/)
* [OWASP Application Security Verification Standard : V1 Architecture, conception et modélisation des menaces](https://owasp-aasvs.readthedocs.io/en/latest/v1.html)
* [OWASP Dependency-Check (pour les bibliothèques Java et .NET)](https://owasp.org/www-project-dependency-check/)
* Guide de test OWASP - cartographier l'architecture de l'application (OTG-INFO-010)
* [Bonnes pratiques OWASP pour les correctifs virtuels](https://owasp.org/www-community/Virtual_Patching_Best_Practices)
* [La réalité malheureuse des bibliothèques non sécurisées](https://www.scribd.com/document/105692739/JeffWilliamsPreso-Sm)
* [Recherche MITRE des expositions et vulnérabilités communes (CVE)](https://www.cve.org)
* [National Vulnerability Database (NVD)](https://nvd.nist.gov)
* [Retire.js pour détecter les bibliothèques JavaScript vulnérables connues](https://retirejs.github.io/retire.js/)
* [Base de données des avis de sécurité GitHub](https://github.com/advisories)
* Base de données et outils d'avis de sécurité des bibliothèques Ruby
* [Contrôles d'intégrité logicielle SAFECode (PDF)](https://safecode.org/publication/SAFECode_Software_Integrity_Controls0610.pdf)
* [Attaque de la chaîne d'approvisionnement Glassworm](https://thehackernews.com/2025/10/self-spreading-glassworm-infects-vs.html)
* [Campagne d'attaque de la chaîne d'approvisionnement PhantomRaven](https://thehackernews.com/2025/10/phantomraven-malware-found-in-126-npm.html)

## Liste des CWE associées

* [CWE-447 Utilisation d'une fonction obsolète](https://cwe.mitre.org/data/definitions/447.html)
* [CWE-1035 A9 du Top 10 2017 : utilisation de composants présentant des vulnérabilités connues](https://cwe.mitre.org/data/definitions/1035.html)
* [CWE-1104 Utilisation de composants tiers non maintenus](https://cwe.mitre.org/data/definitions/1104.html)
* [CWE-1329 Dépendance à un composant qui ne peut pas être mis à jour](https://cwe.mitre.org/data/definitions/1329.html)
* [CWE-1357 Dépendance à un composant dont la fiabilité est insuffisante](https://cwe.mitre.org/data/definitions/1357.html)
* [CWE-1395 Dépendance à un composant tiers vulnérable](https://cwe.mitre.org/data/definitions/1395.html)
