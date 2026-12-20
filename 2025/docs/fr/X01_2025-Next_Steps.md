# Étapes suivantes

Par conception, le Top 10 de l'OWASP est limité aux dix risques les plus importants. Chaque édition du Top 10 examine longuement des risques « à la frontière » susceptibles d'être inclus, mais qui ne sont finalement pas retenus. D'autres risques se sont révélés plus fréquents et plus impactants.

Les deux sujets suivants méritent largement les efforts des organisations qui travaillent à la maturité de leur programme AppSec, des cabinets de conseil en sécurité ou des éditeurs d'outils qui souhaitent élargir la couverture de leurs offres.

## X01:2025 Manque de résilience des applications

### Contexte

Il s'agit d'un changement de nom du déni de service de 2021. Cette catégorie a été renommée car le déni de service décrivait un symptôme plutôt qu'une cause racine. Elle se concentre sur les CWE qui décrivent des faiblesses liées aux problèmes de résilience. Le score de cette catégorie était très proche de celui de A10:2025 - Mauvaise gestion des conditions exceptionnelles. Les CWE pertinentes comprennent : *CWE-400 : consommation de ressources non contrôlée*, *CWE-409 : gestion incorrecte de données fortement compressées (amplification des données)*, *CWE-674 : récursion non contrôlée* et *CWE-835 : boucle dont la condition de sortie est inaccessible (« boucle infinie »)*.

### Tableau des scores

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
   <td>16
   </td>
   <td>20.05%
   </td>
   <td>4.55%
   </td>
   <td>86.01%
   </td>
   <td>41.47%
   </td>
   <td>7.92
   </td>
   <td>3.49
   </td>
   <td>865,066
   </td>
   <td>4,423
   </td>
  </tr>
</table>

### Description

Cette catégorie représente une faiblesse systémique de la manière dont les applications réagissent aux contraintes, aux défaillances et aux cas limites dont elles ne peuvent pas se remettre. Lorsqu'une application ne gère pas correctement, ne supporte pas ou ne surmonte pas les conditions inattendues, les contraintes de ressources et les autres événements défavorables, cela peut facilement entraîner des problèmes de disponibilité (le plus souvent), mais aussi une corruption des données, la divulgation d'informations sensibles, des défaillances en cascade et/ou le contournement de contrôles de sécurité.

En outre, [X02:2025 - Défaillances de la gestion de la mémoire](#x022025-défaillances-de-la-gestion-de-la-mémoire) peut également provoquer la défaillance de l'application, voire du système entier.

### Comment s'en prémunir

Pour prévenir ce type de vulnérabilité, vous devez concevoir vos systèmes en prévoyant les défaillances et la reprise :

* ajouter des limites, des quotas et des mécanismes de basculement, en accordant une attention particulière aux opérations qui consomment le plus de ressources ;
* identifier les pages gourmandes en ressources et planifier en conséquence : réduire la surface d'attaque, notamment en n'exposant pas aux utilisateurs inconnus ou non fiables les gadgets et fonctions inutiles qui nécessitent beaucoup de ressources (par exemple du processeur ou de la mémoire) ;
* effectuer une validation stricte des entrées à l'aide de listes d'autorisation et de limites de taille, puis tester rigoureusement ;
* limiter la taille des réponses et ne jamais renvoyer de réponses brutes au client (les traiter côté serveur) ;
* choisir par défaut un état sûr et fermé (jamais ouvert), refuser par défaut et annuler en cas d'erreur ;
* éviter les appels synchrones bloquants dans les threads de requête (utiliser l'asynchrone ou le non-bloquant, prévoir des délais d'expiration, des limites de concurrence, etc.) ;
* tester soigneusement les fonctionnalités de gestion des erreurs ;
* implémenter des modèles de résilience tels que les coupe-circuits, les cloisons, la logique de nouvelle tentative et la dégradation progressive ;
* effectuer des tests de performance et de charge ; ajouter de l'ingénierie du chaos si votre appétence au risque le permet ;
* implémenter et concevoir une redondance lorsque cela est raisonnable et financièrement abordable ;
* implémenter la surveillance, l'observabilité et les alertes ;
* filtrer les adresses d'expéditeur invalides conformément à la RFC 2267 ;
* bloquer les botnets connus à partir de leurs empreintes, de leurs adresses IP ou dynamiquement selon leur comportement ;
* preuve de travail : lancer du côté des *attaquants* les opérations consommatrices de ressources, afin qu'elles aient peu d'impact sur les utilisateurs normaux mais affectent les bots qui tentent d'envoyer un grand nombre de requêtes. Rendre la preuve de travail plus difficile lorsque la charge générale du système augmente, notamment pour les systèmes moins fiables ou qui semblent être pilotés par des bots ;
* limiter la durée des sessions côté serveur en fonction de l'inactivité et prévoir une expiration finale ;
* limiter le stockage des informations liées aux sessions.

### Exemples de scénarios d'attaque

**Scénario n° 1 :** les attaquants consomment intentionnellement des ressources applicatives pour provoquer des défaillances dans le système, ce qui entraîne un déni de service. Il peut s'agir de l'épuisement de la mémoire, du remplissage de l'espace disque, de la saturation du processeur ou de l'ouverture d'un nombre illimité de connexions.

**Scénario n° 2 :** le fuzzing des entrées conduit à des réponses conçues pour perturber la logique métier de l'application.

**Scénario n° 3 :** les attaquants ciblent les dépendances de l'application, mettent hors service des API ou d'autres services externes et empêchent l'application de continuer à fonctionner.

### Références

* [Aide-mémoire OWASP : déni de service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
* [OWASP MASVS‑RESILIENCE](https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/)
* [Bonnes pratiques ASP.NET Core (Microsoft)](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/best-practices?view=aspnetcore-9.0)
* [Résilience des microservices : cloison contre coupe-circuit (Parser)](https://medium.com/@parserdigital/resilience-in-microservices-bulkhead-vs-circuit-breaker-54364c1f9d53)
* [Modèle de cloison (Geeks for Geeks)](https://www.geeksforgeeks.org/system-design/bulkhead-pattern/)
* [NIST Cybersecurity Framework (CSF)](https://www.nist.gov/cyberframework)
* [Éviter les appels bloquants : passer à l'asynchrone en Java (Devlane)](https://www.devlane.com/blog/avoid-blocking-calls-go-async-in-java)

### Liste des CWE associées

* [CWE-73 Contrôle externe du nom ou du chemin d'un fichier](https://cwe.mitre.org/data/definitions/73.html)
* [CWE-183 Liste permissive des entrées autorisées](https://cwe.mitre.org/data/definitions/183.html)
* [CWE-256 Stockage en clair d'un mot de passe](https://cwe.mitre.org/data/definitions/256.html)
* [CWE-266 Attribution incorrecte de privilèges](https://cwe.mitre.org/data/definitions/266.html)
* [CWE-269 Gestion incorrecte des privilèges](https://cwe.mitre.org/data/definitions/269.html)
* [CWE-286 Gestion incorrecte des utilisateurs](https://cwe.mitre.org/data/definitions/286.html)
* [CWE-311 Chiffrement manquant de données sensibles](https://cwe.mitre.org/data/definitions/311.html)
* [CWE-312 Stockage en clair d'informations sensibles](https://cwe.mitre.org/data/definitions/312.html)
* [CWE-313 Stockage en clair dans un fichier ou sur un disque](https://cwe.mitre.org/data/definitions/313.html)
* [CWE-316 Stockage en clair d'informations sensibles en mémoire](https://cwe.mitre.org/data/definitions/316.html)
* [CWE-362 Exécution concurrente utilisant une ressource partagée avec une synchronisation incorrecte (« condition de course »)](https://cwe.mitre.org/data/definitions/362.html)
* [CWE-382 Mauvaises pratiques J2EE : utilisation de System.exit()](https://cwe.mitre.org/data/definitions/382.html)
* [CWE-419 Canal principal non protégé](https://cwe.mitre.org/data/definitions/419.html)
* [CWE-434 Téléversement sans restriction de fichiers de type dangereux](https://cwe.mitre.org/data/definitions/434.html)
* [CWE-436 Conflit d'interprétation](https://cwe.mitre.org/data/definitions/436.html)
* [CWE-444 Interprétation incohérente des requêtes HTTP (« désynchronisation des requêtes/réponses HTTP »)](https://cwe.mitre.org/data/definitions/444.html)
* [CWE-451 Présentation incorrecte d'informations critiques dans l'interface utilisateur (UI)](https://cwe.mitre.org/data/definitions/451.html)
* [CWE-454 Initialisation externe de variables ou de magasins de données de confiance](https://cwe.mitre.org/data/definitions/454.html)
* [CWE-472 Contrôle externe d'un paramètre web supposé immuable](https://cwe.mitre.org/data/definitions/472.html)
* [CWE-501 Violation de frontière de confiance](https://cwe.mitre.org/data/definitions/501.html)
* [CWE-522 Identifiants insuffisamment protégés](https://cwe.mitre.org/data/definitions/522.html)
* [CWE-525 Utilisation du cache d'un navigateur web contenant des informations sensibles](https://cwe.mitre.org/data/definitions/525.html)
* [CWE-539 Utilisation de cookies persistants contenant des informations sensibles](https://cwe.mitre.org/data/definitions/539.html)
* [CWE-598 Utilisation de la méthode GET avec des chaînes de requête sensibles](https://cwe.mitre.org/data/definitions/598.html)
* [CWE-602 Application côté client de la sécurité côté serveur](https://cwe.mitre.org/data/definitions/602.html)
* [CWE-628 Appel de fonction avec des arguments spécifiés incorrectement](https://cwe.mitre.org/data/definitions/628.html)
* [CWE-642 Contrôle externe de données d'état critiques](https://cwe.mitre.org/data/definitions/642.html)
* [CWE-646 Dépendance au nom ou à l'extension d'un fichier fourni de l'extérieur](https://cwe.mitre.org/data/definitions/646.html)
* [CWE-653 Isolation ou compartimentage incorrect](https://cwe.mitre.org/data/definitions/653.html)
* [CWE-656 Dépendance à la sécurité par l'obscurité](https://cwe.mitre.org/data/definitions/656.html)
* [CWE-657 Violation des principes de conception sécurisée](https://cwe.mitre.org/data/definitions/657.html)
* [CWE-676 Utilisation d'une fonction potentiellement dangereuse](https://cwe.mitre.org/data/definitions/676.html)
* [CWE-693 Défaillance d'un mécanisme de protection](https://cwe.mitre.org/data/definitions/693.html)
* [CWE-799 Contrôle incorrect de la fréquence des interactions](https://cwe.mitre.org/data/definitions/799.html)
* [CWE-807 Dépendance à des entrées non fiables dans une décision de sécurité](https://cwe.mitre.org/data/definitions/807.html)
* [CWE-841 Application incorrecte d'un flux comportemental](https://cwe.mitre.org/data/definitions/841.html)
* [CWE-1021 Restriction incorrecte des couches ou cadres d'interface utilisateur rendus](https://cwe.mitre.org/data/definitions/1021.html)
* [CWE-1022 Utilisation d'un lien web vers une cible non fiable avec accès à window.opener](https://cwe.mitre.org/data/definitions/1022.html)
* [CWE-1125 Surface d'attaque excessive](https://cwe.mitre.org/data/definitions/1125.html)

## X02:2025 Défaillances de la gestion de la mémoire

### Contexte

Des langages comme Java, C#, JavaScript/TypeScript (Node.js), Go et Rust dans son sous-ensemble sûr garantissent la sécurité de la mémoire. Les problèmes de gestion de la mémoire surviennent surtout dans les langages qui ne garantissent pas cette sécurité, comme C et C++. Cette catégorie a obtenu le score le plus faible dans l'enquête communautaire et un score faible dans les données, malgré le troisième plus grand nombre de CVE associés. Nous pensons que cela s'explique par la prédominance des applications web sur les applications de bureau plus traditionnelles. Les vulnérabilités de gestion de la mémoire obtiennent fréquemment les scores CVSS les plus élevés.

### Tableau des scores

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
   <td>24
   </td>
   <td>2.96%
   </td>
   <td>1.13%
   </td>
   <td>55.62%
   </td>
   <td>28.45%
   </td>
   <td>6.75
   </td>
   <td>4.82
   </td>
   <td>220,414
   </td>
   <td>30,978
   </td>
  </tr>
</table>

### Description

Lorsqu'une application doit gérer elle-même la mémoire, il est très facile de commettre des erreurs. Les langages sûrs pour la mémoire sont de plus en plus utilisés, mais de nombreux systèmes anciens sont encore en production dans le monde entier, de nouveaux systèmes bas niveau nécessitent l'utilisation de langages qui ne garantissent pas la sécurité de la mémoire, et des applications web interagissent avec des mainframes, des appareils IoT, des micrologiciels et d'autres systèmes qui peuvent être contraints de gérer leur propre mémoire. Parmi les CWE représentatives figurent *CWE-120 : copie d'un tampon sans vérification de la taille de l'entrée (« dépassement de tampon classique »)* et *CWE-121 : dépassement de tampon fondé sur la pile*.

Les défaillances de gestion de la mémoire peuvent se produire lorsque :

* vous n'allouez pas assez de mémoire pour une variable ;
* vous ne validez pas les entrées, ce qui provoque un dépassement du tas, de la pile ou d'un tampon ;
* vous stockez une valeur de données plus grande que ce que le type de la variable peut contenir ;
* vous tentez d'utiliser une mémoire ou un espace d'adressage non alloué ;
* vous créez des erreurs de décalage d'une unité (vous comptez à partir de 1 au lieu de zéro) ;
* vous tentez d'accéder à un objet après sa libération ;
* vous utilisez des variables non initialisées ;
* vous fuyez de la mémoire ou utilisez toute la mémoire disponible à la suite d'une erreur, jusqu'à faire échouer votre application.

Les défaillances de gestion de la mémoire peuvent entraîner la défaillance de l'application, voire du système entier ; voir également [X01:2025 - Manque de résilience des applications](#x012025-manque-de-résilience-des-applications).

### Comment s'en prémunir

Le meilleur moyen de prévenir les défaillances de gestion de la mémoire est d'utiliser un langage sûr pour la mémoire. Rust, Java, Go, C#, Python, Swift, Kotlin et JavaScript en sont des exemples. Lors de la création de nouvelles applications, efforcez-vous de convaincre votre organisation que la courbe d'apprentissage justifie le passage à un langage sûr pour la mémoire. En cas de refonte complète, préconisez la réécriture dans un langage sûr pour la mémoire lorsque cela est possible et réalisable.

Si vous ne pouvez pas utiliser un langage sûr pour la mémoire, effectuez les opérations suivantes :

* activer les fonctionnalités serveur qui rendent les erreurs de gestion de la mémoire plus difficiles à exploiter : randomisation de l'espace d'adressage (ASLR), protection contre l'exécution des données (DEP) et protection contre l'écrasement de la gestion structurée des exceptions (SEHOP) ;
* surveiller l'application à la recherche de fuites de mémoire ;
* valider très soigneusement toutes les entrées du système et rejeter toute entrée qui ne respecte pas les attentes ;
* étudier le langage utilisé et dresser une liste des fonctions non sûres et plus sûres, puis la partager avec toute l'équipe. Si possible, l'ajouter aux recommandations ou à la norme de codage sécurisé. Par exemple, en C, préférer `strncpy()` à `strcpy()` et `strncat()` à `strcat()` ;
* utiliser les bibliothèques de sécurité mémoire proposées par le langage ou le framework, par exemple Safestringlib ou SafeStr ;
* utiliser autant que possible des tampons et chaînes gérés plutôt que des tableaux et pointeurs bruts ;
* suivre une formation au codage sécurisé centrée sur les problèmes de mémoire et/ou sur le langage choisi. Informer le formateur de vos préoccupations concernant les défaillances de gestion de la mémoire ;
* effectuer des revues de code et/ou des analyses statiques ;
* utiliser des outils du compilateur qui facilitent la gestion de la mémoire, tels que StackShield, StackGuard et Libsafe ;
* effectuer un fuzzing sur chaque entrée du système ;
* si un test d'intrusion est réalisé, informer le testeur de vos préoccupations concernant les défaillances de gestion de la mémoire et lui demander d'y prêter une attention particulière ;
* corriger toutes les erreurs et tous les avertissements du compilateur. Ne pas ignorer les avertissements sous prétexte que le programme compile ;
* s'assurer que l'infrastructure sous-jacente est régulièrement corrigée, analysée et renforcée ;
* surveiller spécifiquement l'infrastructure sous-jacente pour détecter les vulnérabilités mémoire potentielles et autres défaillances ;
* envisager d'utiliser des [canaris](https://en.wikipedia.org/wiki/Buffer_overflow_protection#Canaries) pour protéger la pile d'adresses contre les attaques par dépassement.

### Exemples de scénarios d'attaque

**Scénario n° 1 :** les dépassements de tampon sont la vulnérabilité mémoire la plus connue. Un attaquant soumet davantage d'informations dans un champ que celui-ci ne peut en accepter, ce qui fait déborder le tampon créé pour la variable sous-jacente. Lors d'une attaque réussie, les caractères en dépassement écrasent le pointeur de pile, permettant à l'attaquant d'insérer des instructions malveillantes dans le programme.

**Scénario n° 2 :** l'utilisation après libération (Use-After-Free, UAF) est suffisamment fréquente pour constituer un signalement semi-courant dans les programmes de bug bounty des navigateurs. Imaginez un navigateur web qui traite du JavaScript manipulant des éléments du DOM. L'attaquant élabore une charge JavaScript qui crée un objet (par exemple un élément DOM) et obtient des références vers celui-ci. Par une manipulation soigneuse, il force le navigateur à libérer la mémoire de l'objet tout en conservant un pointeur pendant. Avant que le navigateur ne réalise que la mémoire a été libérée, l'attaquant alloue un nouvel objet qui occupe le même espace mémoire. Lorsque le navigateur tente d'utiliser le pointeur original, celui-ci pointe désormais vers des données contrôlées par l'attaquant. Si ce pointeur correspondait à une table de fonctions virtuelles, l'attaquant peut rediriger l'exécution du code vers sa charge utile.

**Scénario n° 3 :** un service réseau accepte une entrée utilisateur, ne la valide ni ne la nettoie correctement, puis la transmet directement à la fonction de journalisation. L'entrée utilisateur est transmise à la fonction de journalisation sous la forme `syslog(user_input)` au lieu de `syslog("%s", user_input)`, sans spécifier le format. L'attaquant envoie des charges utiles malveillantes contenant des spécificateurs de format tels que `%x` pour lire la mémoire de la pile (divulgation de données sensibles) ou `%n` pour écrire à des adresses mémoire. En combinant plusieurs spécificateurs de format, il peut cartographier la pile, localiser des adresses importantes puis les écraser. Il s'agit d'une vulnérabilité de chaîne de format (format de chaîne non contrôlé).

Remarque : les navigateurs modernes utilisent plusieurs niveaux de défense contre ces attaques, notamment le [bac à sable du navigateur](https://www.geeksforgeeks.org/ethical-hacking/what-is-browser-sandboxing/#types-of-browser-sandboxing), ASLR, DEP/NX, RELRO et PIE. Une attaque par défaillance de gestion de la mémoire contre un navigateur n'est pas simple à réaliser.

### Références

* [Pages communautaires OWASP : fuite de mémoire](https://owasp.org/www-community/vulnerabilities/Memory_leak), [double libération de mémoire](https://owasp.org/www-community/vulnerabilities/Doubly_freeing_memory) et [dépassement de tampon](https://owasp.org/www-community/vulnerabilities/Buffer_Overflow)
* [Awesome Fuzzing : liste de ressources de fuzzing](https://github.com/secfigo/Awesome-Fuzzing)
* [Blog Project Zero](https://googleprojectzero.blogspot.com)
* [Blog Microsoft MSRC](https://www.microsoft.com/en-us/msrc/blog)

### Liste des CWE associées

* [CWE-14 Suppression par le compilateur du code qui efface les tampons](https://cwe.mitre.org/data/definitions/14.html)
* [CWE-119 Restriction incorrecte d'opérations dans les limites d'un tampon mémoire](https://cwe.mitre.org/data/definitions/119.html)
* [CWE-120 Copie d'un tampon sans vérification de la taille de l'entrée (« dépassement de tampon classique »)](https://cwe.mitre.org/data/definitions/120.html)
* [CWE-121 Dépassement de tampon fondé sur la pile](https://cwe.mitre.org/data/definitions/121.html)
* [CWE-122 Dépassement de tampon fondé sur le tas](https://cwe.mitre.org/data/definitions/122.html)
* [CWE-124 Écriture avant le début d'un tampon (« sous-dépassement de tampon »)](https://cwe.mitre.org/data/definitions/124.html)
* [CWE-125 Lecture hors limites](https://cwe.mitre.org/data/definitions/125.html)
* [CWE-126 Lecture au-delà de la fin d'un tampon](https://cwe.mitre.org/data/definitions/126.html)
* [CWE-190 Dépassement ou bouclage d'entier](https://cwe.mitre.org/data/definitions/190.html)
* [CWE-191 Sous-dépassement d'entier (bouclage)](https://cwe.mitre.org/data/definitions/191.html)
* [CWE-196 Erreur de conversion d'un type non signé vers un type signé](https://cwe.mitre.org/data/definitions/196.html)
* [CWE-367 Condition de course entre vérification et utilisation (TOCTOU)](https://cwe.mitre.org/data/definitions/367.html)
* [CWE-415 Double libération](https://cwe.mitre.org/data/definitions/415.html)
* [CWE-416 Utilisation après libération](https://cwe.mitre.org/data/definitions/416.html)
* [CWE-457 Utilisation d'une variable non initialisée](https://cwe.mitre.org/data/definitions/457.html)
* [CWE-459 Nettoyage incomplet](https://cwe.mitre.org/data/definitions/459.html)
* [CWE-467 Utilisation de sizeof() sur un type pointeur](https://cwe.mitre.org/data/definitions/467.html)
* [CWE-787 Écriture hors limites](https://cwe.mitre.org/data/definitions/787.html)
* [CWE-788 Accès à un emplacement mémoire après la fin du tampon](https://cwe.mitre.org/data/definitions/788.html)
* [CWE-824 Accès à un pointeur non initialisé](https://cwe.mitre.org/data/definitions/824.html)

## X03:2025 Confiance inappropriée dans le code généré par l'IA (« vibe coding »)

### Contexte

Le monde entier parle actuellement de l'IA et l'utilise, notamment les développeurs logiciels. Bien qu'il n'existe actuellement aucun CVE ou CWE lié au code généré par l'IA, il est bien connu et documenté que le code généré par l'IA contient souvent davantage de vulnérabilités que le code écrit par des êtres humains.

### Description

Les pratiques de développement logiciel évoluent pour inclure non seulement du code écrit avec l'aide de l'IA, mais aussi du code écrit et commité presque entièrement sans supervision humaine (ce que l'on appelle souvent le *vibe coding*). De même qu'il n'a jamais été judicieux de copier sans réfléchir des extraits de code depuis des blogs ou des sites web, le problème est ici amplifié. Les extraits de code corrects et sécurisés étaient et restent rares, et peuvent être statistiquement négligés par l'IA en raison de contraintes liées à ses systèmes.

### Comment s'en prémunir

Nous invitons toutes les personnes qui écrivent du code à tenir compte des éléments suivants lorsqu'elles utilisent l'IA :

* vous devez pouvoir lire et comprendre entièrement tout le code que vous soumettez, même s'il a été écrit par une IA ou copié depuis un forum en ligne. Vous êtes responsable de tout le code que vous commitez ;
* vous devez examiner soigneusement tout code assisté par l'IA afin d'y rechercher des vulnérabilités, idéalement de vos propres yeux et à l'aide d'outils de sécurité conçus à cet effet (comme l'analyse statique). Envisagez d'utiliser les techniques classiques de revue de code décrites dans la [série d'aide-mémoire OWASP : revue de code sécurisé](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html) ;
* dans l'idéal, écrivez votre propre code, laissez l'IA proposer des améliorations, vérifiez le code de l'IA et laissez-la apporter des corrections jusqu'à ce que le résultat vous convienne ;
* envisagez d'utiliser un serveur de génération augmentée par récupération (RAG) contenant vos propres exemples de code sécurisé et relu ainsi que votre documentation, comme les recommandations, normes ou politiques de codage sécurisé de votre organisation, et faites appliquer vos politiques ou normes par le serveur RAG ;
* envisagez d'acheter des outils qui implémentent des garde-fous de confidentialité et de sécurité pour les IA de votre choix ;
* envisagez d'acheter une IA privée, idéalement avec un accord contractuel (y compris un accord de confidentialité) stipulant que l'IA ne doit pas être entraînée sur les données, requêtes, codes ou autres informations sensibles de votre organisation ;
* envisagez d'implémenter un serveur Model Context Protocol (MCP) entre votre IDE et votre IA, puis configurez-le pour imposer l'utilisation des outils de sécurité de votre choix ;
* implémentez des politiques et des processus dans votre SDLC afin d'informer les développeurs (et tous les employés) de la manière dont ils doivent, ou ne doivent pas, utiliser l'IA dans votre organisation ;
* créez une liste de prompts pertinents et efficaces qui tiennent compte des bonnes pratiques de sécurité informatique. Dans l'idéal, ils doivent également prendre en compte vos recommandations internes de codage sécurisé. Les développeurs peuvent utiliser ces prompts comme point de départ pour leurs programmes ;
* l'IA fera probablement partie de chaque phase du cycle de vie du développement des systèmes. Apprenez à l'utiliser efficacement et en toute sécurité, et utilisez-la avec discernement ;
* il n'est **<u>pas</u>** recommandé d'utiliser le *vibe coding* pour les fonctions complexes, les programmes critiques pour le métier ou les programmes utilisés pendant une longue période ;
* implémentez des contrôles et des garde-fous techniques contre l'utilisation d'une IA fantôme (*Shadow AI*) ;
* formez vos développeurs à vos politiques ainsi qu'à une utilisation sûre de l'IA et aux bonnes pratiques d'utilisation de l'IA dans le développement logiciel.

### Références

* [Aide-mémoire OWASP : revue de code sécurisé](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html)

### Liste des CWE associées

- aucune -
