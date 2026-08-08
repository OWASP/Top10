# A06:2025 Conception non sécurisée ![icône](../assets/TOP_10_Icons_Final_Insecure_Design.png){: style="height:80px;width:80px" align="right"}

## Contexte

La conception non sécurisée recule de deux places, de la 4e à la 6e, tandis que **[A02:2025 - Mauvaise configuration de sécurité](A02_2025-Security_Misconfiguration.md)** et **[A03:2025 - Défaillances de la chaîne d'approvisionnement logicielle](A03_2025-Software_Supply_Chain_Failures.md)** la dépassent. Cette catégorie a été introduite en 2021 et nous avons constaté des améliorations notables du secteur dans le domaine de la modélisation des menaces, ainsi qu'un intérêt accru pour la conception sécurisée. Elle porte sur les risques liés aux défauts de conception et d'architecture, et encourage un recours accru à la modélisation des menaces, aux modèles de conception sécurisés et aux architectures de référence. Cela inclut les défauts de logique métier d'une application, par exemple l'absence de définition des changements d'état indésirables ou inattendus au sein d'une application. En tant que communauté, nous devons aller au-delà du « shift-left » dans le domaine du codage et nous intéresser aux activités antérieures au code, comme la rédaction des exigences et la conception des applications, qui sont essentielles aux principes de la sécurité par la conception (voir par exemple **[Mettre en place un programme moderne de sécurité des applications : phase de planification et de conception](0x03_2025-Establishing_a_Modern_Application_Security_Program.md)**). Parmi les énumérations des faiblesses courantes (CWE) notables figurent *CWE-256 : stockage non protégé des identifiants*, *CWE-269 : gestion incorrecte des privilèges*, *CWE-434 : téléversement sans restriction de fichiers de type dangereux*, *CWE-501 : violation de frontière de confiance* et *CWE-522 : identifiants insuffisamment protégés*.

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
   <td>39
   </td>
   <td>22.18%
   </td>
   <td>1.86%
   </td>
   <td>88.76%
   </td>
   <td>35.18%
   </td>
   <td>6.96
   </td>
   <td>4.05
   </td>
   <td>729,882
   </td>
   <td>7,647
   </td>
  </tr>
</table>

## Description

La conception non sécurisée est une catégorie générale qui représente différentes faiblesses, exprimées comme une « conception de contrôles absente ou inefficace ». La conception non sécurisée n'est pas à l'origine de toutes les autres catégories de risques du Top 10. Il faut noter la différence entre conception non sécurisée et implémentation non sécurisée. Nous distinguons les défauts de conception des défauts d'implémentation pour une bonne raison : ils ont des causes racines différentes, surviennent à des moments différents du processus de développement et appellent des remédiations différentes. Une conception sécurisée peut néanmoins comporter des défauts d'implémentation entraînant des vulnérabilités exploitables. Une conception non sécurisée ne peut pas être corrigée par une implémentation parfaite, car les contrôles de sécurité nécessaires n'ont jamais été créés pour se défendre contre des attaques spécifiques. L'absence de profilage des risques métier inhérents au logiciel ou au système développé est l'un des facteurs qui contribuent à une conception non sécurisée ; elle empêche de déterminer le niveau de sécurité requis pour la conception.

Une conception sécurisée repose sur trois éléments essentiels :

* la collecte des exigences et la gestion des ressources ;
* la création d'une conception sécurisée ;
* la mise en place d'un cycle de vie du développement sécurisé.

### Exigences et gestion des ressources

Recueillez et négociez avec le métier les exigences métier d'une application, y compris les exigences de protection relatives à la confidentialité, à l'intégrité, à la disponibilité et à l'authenticité de tous les actifs de données, ainsi que la logique métier attendue. Tenez compte de l'exposition de votre application et de la nécessité éventuelle de séparer les locataires, au-delà des séparations nécessaires au contrôle d'accès. Rassemblez les exigences techniques, y compris les exigences de sécurité fonctionnelles et non fonctionnelles. Planifiez et négociez le budget couvrant la conception, la construction, les tests et l'exploitation, y compris les activités de sécurité.

### Conception sécurisée

La conception sécurisée est une culture et une méthodologie qui évaluent constamment les menaces et garantissent que le code est conçu et testé de manière robuste afin de prévenir les méthodes d'attaque connues. La modélisation des menaces doit être intégrée aux sessions d'affinage (ou activités équivalentes) ; recherchez les changements dans les flux de données, le contrôle d'accès et les autres contrôles de sécurité. Lors de la rédaction des récits utilisateurs, déterminez le flux correct et les états d'échec, et assurez-vous qu'ils sont bien compris et approuvés par les parties responsables et concernées. Analysez les hypothèses et les conditions des flux nominaux et des flux d'échec pour vérifier qu'elles restent exactes et souhaitables. Déterminez comment valider les hypothèses et imposer les conditions nécessaires à un comportement correct. Assurez-vous que les résultats sont documentés dans le récit utilisateur. Tirez les leçons des erreurs et proposez des incitations positives pour encourager les améliorations. La conception sécurisée n'est ni un ajout ni un outil que l'on peut greffer à un logiciel.

### Cycle de vie du développement sécurisé

Un logiciel sécurisé nécessite un cycle de vie du développement sécurisé, un modèle de conception sécurisé, une méthodologie de « chemin pavé », une bibliothèque de composants sécurisés, des outils appropriés, une modélisation des menaces et des analyses rétrospectives des incidents utilisées pour améliorer le processus. Sollicitez vos spécialistes de la sécurité au début d'un projet logiciel, pendant toute sa durée et pour la maintenance continue du logiciel. Envisagez d'utiliser le [Software Assurance Maturity Model (SAMM) de l'OWASP](https://owaspsamm.org/) pour structurer vos efforts de développement logiciel sécurisé.

La responsabilité individuelle des développeurs est souvent sous-estimée. Favorisez une culture de sensibilisation, de responsabilité et d'atténuation proactive des risques. Des échanges réguliers sur la sécurité (par exemple lors de sessions de modélisation des menaces) peuvent créer un état d'esprit qui intègre la sécurité à toutes les décisions importantes de conception.

## Comment s'en prémunir

* établir et utiliser un cycle de vie du développement sécurisé avec l'aide de professionnels de l'AppSec pour évaluer et concevoir les contrôles liés à la sécurité et à la confidentialité ;
* établir et utiliser une bibliothèque de modèles de conception sécurisés ou de composants de type « chemin pavé » ;
* utiliser la modélisation des menaces pour les parties critiques de l'application, notamment l'authentification, le contrôle d'accès, la logique métier et les flux clés ;
* utiliser la modélisation des menaces comme outil pédagogique pour développer une culture de la sécurité ;
* intégrer le vocabulaire et les contrôles de sécurité aux récits utilisateurs ;
* intégrer des contrôles de plausibilité à chaque niveau de l'application, du frontend au backend ;
* écrire des tests unitaires et d'intégration pour valider la résistance de tous les flux critiques au modèle de menace. Compiler des cas d'utilisation et des cas d'utilisation abusive pour chaque niveau de l'application ;
* séparer les couches aux niveaux système et réseau, selon l'exposition et les besoins de protection ;
* séparer solidement les locataires par conception à tous les niveaux.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** un processus de récupération d'identifiants peut comporter des « questions et réponses », interdites par la norme NIST 800-63b, l'OWASP ASVS et le Top 10 de l'OWASP. Les questions et réponses ne peuvent pas constituer une preuve d'identité fiable, puisque plusieurs personnes peuvent connaître les réponses. Cette fonctionnalité devrait être supprimée et remplacée par une conception plus sûre.

**Scénario n° 2 :** une chaîne de cinémas autorise des réductions pour les réservations de groupe et fixe à quinze le nombre maximal de participants avant d'exiger un acompte. Les attaquants pourraient modéliser les menaces de ce flux et vérifier s'ils peuvent trouver un vecteur d'attaque dans la logique métier de l'application, par exemple réserver six cents places dans tous les cinémas à la fois en quelques requêtes, entraînant une perte de revenus considérable.

**Scénario n° 3 :** le site de commerce électronique d'une chaîne de magasins ne protège pas contre les bots utilisés par des revendeurs pour acheter des cartes graphiques haut de gamme et les revendre sur des sites d'enchères. Cela nuit fortement à la réputation des fabricants de cartes graphiques et des propriétaires de la chaîne de magasins, et crée un ressentiment durable chez les passionnés qui ne peuvent obtenir ces cartes à aucun prix. Une conception anti-bot attentive et des règles de logique métier, comme l'identification d'achats effectués quelques secondes après la mise en disponibilité, pourraient détecter les achats inauthentiques et rejeter ces transactions.

## Références

* [Aide-mémoire OWASP : principes de conception sécurisée](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html)
* [OWASP SAMM : conception | architecture sécurisée](https://owaspsamm.org/model/design/secure-architecture/)
* [OWASP SAMM : conception | évaluation des menaces](https://owaspsamm.org/model/design/threat-assessment/)
* [NIST – recommandations sur les normes minimales de vérification des logiciels par les développeurs](https://www.nist.gov/publications/guidelines-minimum-standards-developer-verification-software)
* [Manifeste de la modélisation des menaces](https://threatmodelingmanifesto.org/)
* [Awesome Threat Modeling](https://github.com/hysnsec/awesome-threat-modelling)

## Liste des CWE associées

* [CWE-73 Contrôle externe du nom ou du chemin d'un fichier](https://cwe.mitre.org/data/definitions/73.html)
* [CWE-183 Liste permissive des entrées autorisées](https://cwe.mitre.org/data/definitions/183.html)
* [CWE-256 Stockage non protégé des identifiants](https://cwe.mitre.org/data/definitions/256.html)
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
* [CWE-444 Interprétation incohérente des requêtes HTTP (« désynchronisation des requêtes HTTP »)](https://cwe.mitre.org/data/definitions/444.html)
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
* [CWE-653 Compartimentage insuffisant](https://cwe.mitre.org/data/definitions/653.html)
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
