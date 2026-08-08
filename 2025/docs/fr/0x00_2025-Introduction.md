![Logo OWASP](../assets/TOP_10_logo_Final_Logo_Colour.png)

# Les dix risques les plus critiques pour la sécurité des applications web

# Introduction

Bienvenue dans la 8e édition du Top 10 de l'OWASP !

Un immense merci à toutes les personnes qui ont contribué à l'enquête en fournissant des données et des points de vue. Sans vous, cette édition n'aurait pas été possible. **MERCI !**

## Présentation du Top 10 de l'OWASP : 2025

* [A01:2025 - Contrôles d'accès défaillants](A01_2025-Broken_Access_Control.md)
* [A02:2025 - Mauvaise configuration de sécurité](A02_2025-Security_Misconfiguration.md)
* [A03:2025 - Défaillances de la chaîne d'approvisionnement logicielle](A03_2025-Software_Supply_Chain_Failures.md)
* [A04:2025 - Défaillances cryptographiques](A04_2025-Cryptographic_Failures.md)
* [A05:2025 - Injection](A05_2025-Injection.md)
* [A06:2025 - Conception non sécurisée](A06_2025-Insecure_Design.md)
* [A07:2025 - Défaillances de l'authentification](A07_2025-Authentication_Failures.md)
* [A08:2025 - Défaillances d'intégrité du logiciel ou des données](A08_2025-Software_or_Data_Integrity_Failures.md)
* [A09:2025 - Défaillances de la journalisation et des alertes de sécurité](A09_2025-Security_Logging_and_Alerting_Failures.md)
* [A10:2025 - Mauvaise gestion des conditions exceptionnelles](A10_2025-Mishandling_of_Exceptional_Conditions.md)

## Ce qui a changé dans le Top 10 en 2025

Le Top 10 2025 comporte deux nouvelles catégories et une consolidation. Nous nous sommes efforcés de rester autant que possible centrés sur les causes racines plutôt que sur les symptômes. Compte tenu de la complexité du génie logiciel et de la sécurité logicielle, il est pratiquement impossible de créer dix catégories sans un certain degré de chevauchement.

![Mise en correspondance](../assets/2025-mappings.png)

* **[A01:2025 - Contrôles d'accès défaillants](A01_2025-Broken_Access_Control.md)** conserve sa première place en tant que risque de sécurité des applications le plus grave ; les données communiquées indiquent qu'en moyenne, 3,73 % des applications testées présentaient au moins une des 40 énumérations des faiblesses courantes (CWE) de cette catégorie. Comme l'indique la ligne en pointillés de la figure ci-dessus, la falsification de requête côté serveur (SSRF) a été intégrée à cette catégorie.
* **[A02:2025 - Mauvaise configuration de sécurité](A02_2025-Security_Misconfiguration.md)** passe de la 5e place en 2021 à la 2e place en 2025. Les mauvaises configurations sont plus fréquentes dans les données de cette édition. 3,00 % des applications testées présentaient au moins une des 16 CWE de cette catégorie. Ce n'est pas surprenant, car le génie logiciel continue d'accroître la part du comportement d'une application fondée sur des configurations.
* **[A03:2025 - Défaillances de la chaîne d'approvisionnement logicielle](A03_2025-Software_Supply_Chain_Failures.md)** élargit [A06:2021 - Composants vulnérables et obsolètes](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) afin de couvrir un périmètre plus large de compromissions au sein de l'écosystème complet des dépendances logicielles, des systèmes de compilation et de l'infrastructure de distribution, ou entre ces éléments. Cette catégorie a été très largement désignée comme une préoccupation majeure par l'enquête communautaire. Elle comporte 5 CWE et est peu présente dans les données collectées, mais nous pensons que cela s'explique par les difficultés de test et espérons que les tests progresseront dans ce domaine. Elle présente le moins d'occurrences dans les données, mais aussi les scores moyens d'exploitabilité et d'impact issus des CVE les plus élevés.
* **[A04:2025 - Défaillances cryptographiques](A04_2025-Cryptographic_Failures.md)** recule de deux places, de la 2e à la 4e. Les données communiquées indiquent qu'en moyenne, 3,80 % des applications présentent au moins une des 32 CWE de cette catégorie. Cette catégorie entraîne souvent l'exposition de données sensibles ou la compromission du système.
* **[A05:2025 - Injection](A05_2025-Injection.md)** recule de deux places, de la 3e à la 5e, tout en conservant sa position relative aux défaillances cryptographiques et à la conception non sécurisée. L'injection est l'une des catégories les plus testées et comporte le plus grand nombre de CVE associés à ses 38 CWE. Elle couvre un éventail de problèmes allant des scripts intersites (fréquence élevée et impact faible) aux vulnérabilités d'injection SQL (fréquence faible et impact élevé).
* **[A06:2025 - Conception non sécurisée](A06_2025-Insecure_Design.md)** recule de deux places, de la 4e à la 6e, tandis que la mauvaise configuration de sécurité et les défaillances de la chaîne d'approvisionnement logicielle la dépassent. Cette catégorie a été introduite en 2021 et nous avons constaté des améliorations notables du secteur dans le domaine de la modélisation des menaces, ainsi qu'un intérêt accru pour la conception sécurisée.
* **[A07:2025 - Défaillances de l'authentification](A07_2025-Authentication_Failures.md)** conserve sa 7e place avec un léger changement de nom (il s'agissait auparavant de « [Défaillances de l'identification et de l'authentification](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) ») afin de mieux refléter les 36 CWE de cette catégorie. Cette catégorie reste importante, mais l'utilisation accrue de frameworks standardisés pour l'authentification semble avoir un effet bénéfique sur le nombre de défaillances d'authentification.
* **[A08:2025 - Défaillances d'intégrité du logiciel ou des données](A08_2025-Software_or_Data_Integrity_Failures.md)** reste à la 8e place. Cette catégorie porte sur l'incapacité à maintenir les frontières de confiance et à vérifier l'intégrité des logiciels, du code et des artefacts de données, à un niveau plus bas que celui des défaillances de la chaîne d'approvisionnement logicielle.
* **[A09:2025 - Défaillances de la journalisation et des alertes de sécurité](A09_2025-Security_Logging_and_Alerting_Failures.md)** reste à la 9e place. Cette catégorie change légèrement de nom (il s'agissait auparavant de [Défaillances de la journalisation et de la surveillance de sécurité](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/)) pour mettre l'accent sur l'importance de la fonction d'alerte nécessaire au déclenchement d'une action appropriée sur les événements de journalisation pertinents. Une journalisation parfaite sans alertes a une valeur minimale pour identifier les incidents de sécurité. Cette catégorie sera toujours sous-représentée dans les données et a de nouveau été élue par les participants à l'enquête communautaire pour figurer dans la liste.
* **[A10:2025 - Mauvaise gestion des conditions exceptionnelles](A10_2025-Mishandling_of_Exceptional_Conditions.md)** est une nouvelle catégorie pour 2025. Elle contient 24 CWE et porte sur la gestion incorrecte des erreurs, les erreurs logiques, les échecs par ouverture et d'autres situations liées aux conditions anormales que les systèmes peuvent rencontrer.

## Méthodologie

Cette édition du Top 10 reste fondée sur les données, sans être guidée aveuglément par celles-ci. Nous avons classé 12 catégories à partir des données communiquées et autorisé la promotion ou la mise en avant de deux catégories à partir des réponses de l'enquête communautaire. Nous le faisons pour une raison fondamentale : l'examen des données communiquées revient essentiellement à regarder le passé. Les chercheurs en sécurité des applications consacrent du temps à identifier de nouvelles vulnérabilités et à élaborer de nouvelles méthodes de test. L'intégration de ces tests dans les outils et les processus prend des semaines, voire des années. Lorsque nous pouvons tester une faiblesse de manière fiable à grande échelle, plusieurs années peuvent s'être écoulées. Il existe également des risques importants que nous ne pourrons peut-être jamais tester de manière fiable et qui ne seront donc pas présents dans les données. Pour équilibrer cette vision, nous utilisons une enquête communautaire afin de demander aux professionnels de la sécurité et du développement des applications qui sont en première ligne quels risques essentiels pourraient être sous-représentés dans les données de test.

## Structure des catégories

Quelques catégories ont changé depuis l'édition précédente du Top 10 de l'OWASP. Voici une synthèse générale de ces changements.

Pour cette édition, nous avons demandé des données sans imposer de restriction sur les CWE, contrairement à l'édition 2021. Nous avons demandé le nombre d'applications testées pour une année donnée (à partir de 2021) et le nombre d'applications présentant au moins une occurrence d'une CWE trouvée lors des tests. Ce format nous permet de suivre la prévalence de chaque CWE dans la population d'applications. Nous ignorons la fréquence pour nos besoins : bien qu'elle puisse être nécessaire dans d'autres situations, elle ne fait que masquer la prévalence réelle dans la population d'applications. Qu'une application présente quatre occurrences d'une CWE ou 4 000 ne fait pas partie du calcul du Top 10. Les testeurs manuels ont notamment tendance à ne répertorier une vulnérabilité qu'une seule fois, quel que soit le nombre de ses répétitions dans une application, tandis que les frameworks de test automatisés répertorient chaque occurrence comme unique. Nous sommes passés d'environ 30 CWE en 2017 à près de 400 en 2021, puis à 589 CWE à analyser dans le jeu de données de cette édition. Nous prévoyons de réaliser ultérieurement des analyses de données supplémentaires en complément. Cette augmentation importante du nombre de CWE impose de modifier la structure des catégories.

Nous avons consacré plusieurs mois au regroupement et à la catégorisation des CWE et aurions pu continuer pendant plusieurs mois encore. Il a bien fallu nous arrêter. Il existe des CWE correspondant à des causes racines et d'autres correspondant à des symptômes : les premières comprennent par exemple « défaillance cryptographique » et « mauvaise configuration », tandis que les secondes comprennent « exposition de données sensibles » et « déni de service ». Nous avons décidé de nous concentrer autant que possible sur les causes racines, car cela est plus logique pour fournir des recommandations d'identification et de remédiation. Se concentrer sur la cause racine plutôt que sur le symptôme n'est pas un concept nouveau : le Top 10 mélange depuis toujours symptômes et causes racines. Les CWE mélangent également symptômes et causes racines ; nous sommes simplement plus explicites sur ce point. Cette édition compte en moyenne 25 CWE par catégorie, avec un minimum de 5 CWE pour A03:2025 - Défaillances de la chaîne d'approvisionnement logicielle et A09:2025 - Défaillances de la journalisation et des alertes de sécurité, et un maximum de 40 CWE pour A01:2025 - Contrôles d'accès défaillants. Nous avons décidé de plafonner à 40 le nombre de CWE par catégorie. Cette structure actualisée offre des avantages supplémentaires pour la formation, car les entreprises peuvent se concentrer sur les CWE pertinentes pour un langage ou un framework.

On nous a demandé pourquoi ne pas passer à une liste de 10 CWE comme Top 10, à l'image du Top 25 des faiblesses logicielles les plus dangereuses de MITRE. Deux raisons principales expliquent pourquoi nous utilisons plusieurs CWE dans les catégories. Premièrement, toutes les CWE n'existent pas dans tous les langages de programmation ou frameworks. Cela crée des problèmes pour les outils et les programmes de formation et de sensibilisation, car une partie du Top 10 peut ne pas être applicable. Deuxièmement, plusieurs CWE peuvent correspondre à une même vulnérabilité courante. Il existe par exemple plusieurs CWE pour l'injection générale, l'injection de commandes, les scripts intersites, les mots de passe codés en dur, l'absence de validation, les dépassements de tampon, le stockage en clair d'informations sensibles et bien d'autres. Selon l'organisation ou le testeur, des CWE différentes peuvent être utilisées. En utilisant une catégorie regroupant plusieurs CWE, nous pouvons élever le niveau de référence et sensibiliser aux différents types de faiblesses susceptibles de relever d'un même nom de catégorie. Dans cette édition du Top 10 2025, les 10 catégories regroupent 248 CWE. Le dictionnaire [téléchargeable auprès de MITRE](https://cwe.mitre.org) contient au total 968 CWE à la date de cette publication.

## Utilisation des données pour sélectionner les catégories

Comme pour l'édition 2021, nous avons utilisé les données CVE pour l'*exploitabilité* et l'*(impact technique)*. Nous avons téléchargé OWASP Dependency-Check et extrait les scores CVSS d'exploitabilité et d'impact, en les regroupant par CWE pertinentes répertoriées dans les CVE. Cela a nécessité beaucoup de recherches et d'efforts : tous les CVE disposent de scores CVSSv2, mais cette version comporte des défauts que CVSSv3 est censée corriger. Après une certaine date, tous les CVE se voient également attribuer un score CVSSv3. En outre, les plages de scores et les formules ont été mises à jour entre CVSSv2 et CVSSv3.

Dans CVSSv2, l'exploitabilité et l'impact (technique) pouvaient tous deux atteindre 10,0, mais la formule les ramenait à 60 % pour l'exploitabilité et à 40 % pour l'impact. Dans CVSSv3, le maximum théorique était limité à 6,0 pour l'exploitabilité et à 4,0 pour l'impact. Une fois la pondération prise en compte, le score d'impact a augmenté en moyenne de près d'un point et demi dans CVSSv3, tandis que l'exploitabilité a diminué en moyenne de près d'un demi-point.

Il existe environ 175 000 enregistrements de CVE associés à des CWE dans la National Vulnerability Database (NVD), extraits d'OWASP Dependency-Check, contre 125 000 en 2021. De plus, 643 CWE uniques sont associées à des CVE, contre 241 en 2021. Parmi les quelque 220 000 CVE extraits, 160 000 possédaient des scores CVSS v2, 156 000 des scores CVSS v3 et 6 000 des scores CVSS v4. De nombreux CVE possèdent plusieurs scores, ce qui explique que leur total dépasse 220 000.

Pour le Top 10 2025, nous avons calculé les scores moyens d'exploitabilité et d'impact de la manière suivante. Nous avons regroupé par CWE tous les CVE disposant de scores CVSS et pondéré les scores d'exploitabilité et d'impact selon le pourcentage de la population disposant de CVSSv3, ainsi que selon la population restante disposant de scores CVSSv2, afin d'obtenir une moyenne globale. Nous avons associé ces moyennes aux CWE du jeu de données pour les utiliser comme scores d'exploitabilité et d'impact (technique) dans l'autre moitié de l'équation du risque.

Pourquoi ne pas utiliser CVSS v4.0, pourriez-vous demander ? Parce que l'algorithme de notation a été fondamentalement modifié et ne fournit plus aussi facilement les scores d'*exploitabilité* ou d'*impact* que CVSSv2 et CVSSv3. Nous tenterons de trouver un moyen d'utiliser la notation CVSS v4.0 dans les prochaines versions du Top 10, mais nous n'avons pas pu déterminer une méthode à temps pour l'édition 2025.

## Pourquoi utiliser une enquête communautaire

Les résultats des données sont largement limités à ce que le secteur peut tester automatiquement. Parlez à un professionnel expérimenté de l'AppSec : il vous parlera des éléments qu'il découvre et des tendances qu'il observe, mais qui ne figurent pas encore dans les données. Il faut du temps pour élaborer des méthodes de test pour certains types de vulnérabilités, puis encore du temps pour automatiser ces tests et les exécuter sur une grande population d'applications. Tout ce que nous découvrons regarde le passé et peut manquer les tendances de la dernière année, qui ne sont pas présentes dans les données.

Nous ne retenons donc dans les données que huit des dix catégories, car celles-ci sont incomplètes. Les deux autres catégories proviennent de l'enquête communautaire du Top 10. Celle-ci permet aux professionnels en première ligne de voter pour les risques qu'ils considèrent comme les plus élevés et qui pourraient ne pas apparaître dans les données (et ne jamais y être exprimés).

## Remerciements à nos contributeurs de données

Les organisations suivantes (ainsi que plusieurs donateurs anonymes) ont généreusement fourni des données portant sur plus de 2,8 millions d'applications, permettant de constituer le jeu de données de sécurité des applications le plus vaste et le plus complet à ce jour. Sans vous, cela n'aurait pas été possible.

* Accenture (Prague)
* Anonymous (plusieurs)
* Bugcrowd
* Contrast Security
* CryptoNet Labs
* Intuitor SoftTech Services
* Orca Security
* Probely
* Semgrep
* Sonar
* usd AG
* Veracode
* Wallarm

## Auteurs principaux

* Andrew van der Stock - X : [@vanderaj](https://x.com/vanderaj)
* Brian Glas - X : [@infosecdad](https://x.com/infosecdad)
* Neil Smithline - X : [@appsecneil](https://x.com/appsecneil)
* Tanya Janca - X : [@shehackspurple](https://x.com/shehackspurple)
* Torsten Gigler - Mastodon : [@torsten_gigler@infosec.exchange](https://infosec.exchange/@torsten_gigler)

## Signaler des problèmes et des pull requests

Veuillez signaler toute correction ou tout problème :

### Liens du projet

* [Page d'accueil](https://owasp.org/www-project-top-ten/)
* [Dépôt GitHub](https://github.com/OWASP/Top10)
