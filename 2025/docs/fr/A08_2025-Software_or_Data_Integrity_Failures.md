# A08:2025 Défaillances d'intégrité du logiciel ou des données ![icône](../assets/TOP_10_Icons_Final_Software_and_Data_Integrity_Failures.png){: style="height:80px;width:80px" align="right"}

## Contexte

Les défaillances d'intégrité du logiciel ou des données restent à la 8e place, avec un léger changement de nom destiné à clarifier la différence avec « défaillances d'intégrité du logiciel *et* des données ». Cette catégorie porte sur l'incapacité à maintenir les frontières de confiance et à vérifier l'intégrité des logiciels, du code et des artefacts de données, à un niveau plus bas que celui des défaillances de la chaîne d'approvisionnement logicielle. Elle concerne les hypothèses relatives aux mises à jour logicielles et aux données critiques, lorsqu'elles ne sont pas vérifiées. Parmi les énumérations des faiblesses courantes (CWE) notables figurent *CWE-829 : Inclusion de fonctionnalités provenant d'une sphère de contrôle non fiable*, *CWE-915 : Modification incorrectement contrôlée d'attributs d'objets déterminés dynamiquement* et *CWE-502 : Désérialisation de données non fiables*.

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
   <td>14
   </td>
   <td>8.98%
   </td>
   <td>2.75%
   </td>
   <td>78.52%
   </td>
   <td>45.49%
   </td>
   <td>7.11
   </td>
   <td>4.79
   </td>
   <td>501,327
   </td>
   <td>3,331
   </td>
  </tr>
</table>

## Description

Les défaillances d'intégrité du logiciel et des données concernent le code et l'infrastructure qui ne protègent pas contre le traitement de code ou de données invalides ou non fiables comme s'ils étaient fiables et valides. Par exemple, une application peut dépendre de plugins, bibliothèques ou modules provenant de sources, dépôts et réseaux de diffusion de contenu (CDN) non fiables. Un pipeline CI/CD non sécurisé qui ne consomme ni ne fournit de contrôles d'intégrité logicielle peut permettre un accès non autorisé, l'introduction de code non sécurisé ou malveillant, ou la compromission du système. Autre exemple : une CI/CD récupère du code ou des artefacts dans des emplacements non fiables et ne les vérifie pas avant utilisation (en contrôlant leur signature ou un mécanisme similaire). Enfin, de nombreuses applications intègrent désormais une fonctionnalité de mise à jour automatique : les mises à jour sont téléchargées sans vérification suffisante de leur intégrité, puis appliquées à l'application auparavant considérée comme fiable. Des attaquants pourraient téléverser leurs propres mises à jour pour qu'elles soient distribuées et exécutées sur toutes les installations. Un autre exemple concerne les objets ou les données encodés ou sérialisés dans une structure qu'un attaquant peut observer et modifier, ce qui crée une vulnérabilité de désérialisation non sécurisée.

## Comment s'en prémunir

* utiliser des signatures numériques ou des mécanismes similaires pour vérifier que le logiciel ou les données proviennent de la source attendue et n'ont pas été modifiés ;
* s'assurer que les bibliothèques et dépendances, comme npm ou Maven, ne consomment que des dépôts fiables. Si votre profil de risque est élevé, envisager d'héberger un dépôt interne de référence, contrôlé et validé ;
* s'assurer qu'un processus de revue du code et des changements de configuration est en place afin de réduire le risque d'introduire du code ou une configuration malveillante dans votre pipeline logiciel ;
* s'assurer que le pipeline CI/CD dispose d'une séparation des responsabilités, d'une configuration et d'un contrôle d'accès appropriés afin de garantir l'intégrité du code circulant dans les processus de construction et de déploiement ;
* s'assurer que des données sérialisées non signées ou non chiffrées ne sont pas reçues de clients non fiables puis utilisées sans contrôle d'intégrité ou signature numérique permettant de détecter leur altération ou la relecture de ces données sérialisées.

## Exemples de scénarios d'attaque

**Scénario n° 1 – Inclusion de fonctionnalités web provenant d'une source non fiable :** une entreprise utilise un fournisseur externe pour fournir des fonctionnalités d'assistance. Par commodité, elle dispose d'une correspondance DNS de `myCompany.SupportProvider.com` vers `support.myCompany.com`. Cela signifie que tous les cookies définis sur le domaine `myCompany.com`, y compris les cookies d'authentification, sont désormais envoyés au fournisseur d'assistance. Toute personne ayant accès à l'infrastructure de ce fournisseur peut voler les cookies de tous les utilisateurs ayant visité `support.myCompany.com` et mener une attaque de détournement de session.

**Scénario n° 2 – Mise à jour non signée :** de nombreux routeurs domestiques, décodeurs, micrologiciels d'appareils et autres systèmes ne vérifient pas les mises à jour au moyen d'un micrologiciel signé. Les micrologiciels non signés sont une cible croissante pour les attaquants et la situation devrait empirer. Il s'agit d'une préoccupation majeure, car il n'existe souvent aucun mécanisme de remédiation autre que la correction dans une version ultérieure et l'attente de l'obsolescence des versions précédentes.

**Scénario n° 3 – Utilisation d'un paquet provenant d'une source non fiable :** un développeur peine à trouver la version mise à jour d'un paquet recherché. Il le télécharge donc non pas depuis le gestionnaire de paquets habituel et fiable, mais depuis un site web. Le paquet n'est pas signé et il est donc impossible d'en garantir l'intégrité. Il contient du code malveillant.

**Scénario n° 4 – Désérialisation non sécurisée :** une application React appelle un ensemble de microservices Spring Boot. Étant des programmeurs fonctionnels, les développeurs ont essayé de garantir l'immutabilité de leur code. La solution retenue consiste à sérialiser l'état utilisateur et à le transmettre dans chaque requête. Un attaquant remarque la signature « rO0 » d'un objet Java (en base64) et utilise le [Java Deserialization Scanner](https://github.com/federicodotta/Java-Deserialization-Scanner) pour obtenir l'exécution de code à distance sur le serveur d'application.

## Références

* [Aide-mémoire OWASP : sécurité de la chaîne d'approvisionnement logicielle](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html)
* [Aide-mémoire OWASP : infrastructure as code](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html)
* [Aide-mémoire OWASP : désérialisation](https://wiki.owasp.org/index.php/Deserialization_Cheat_Sheet)
* [Contrôles d'intégrité logicielle SAFECode](https://safecode.org/publication/SAFECode_Software_Integrity_Controls0610.pdf)
* [Une cyberattaque « pire cauchemar » : l'histoire inconnue du piratage de SolarWinds](https://www.npr.org/2021/04/16/985439655/a-worst-nightmare-cyberattack-the-untold-story-of-the-solarwinds-hack)
* [Compromission du téléverseur Bash de CodeCov](https://about.codecov.io/security-update)
* [Securing DevOps, par Julien Vehent](https://www.manning.com/books/securing-devops)
* [Désérialisation non sécurisée, par Tenendo](https://tenendo.com/insecure-deserialization/)

## Liste des CWE associées

* [CWE-345 Vérification insuffisante de l'authenticité des données](https://cwe.mitre.org/data/definitions/345.html)
* [CWE-353 Prise en charge manquante du contrôle d'intégrité](https://cwe.mitre.org/data/definitions/353.html)
* [CWE-426 Chemin de recherche non fiable](https://cwe.mitre.org/data/definitions/426.html)
* [CWE-427 Élément de chemin de recherche non contrôlé](https://cwe.mitre.org/data/definitions/427.html)
* [CWE-494 Téléchargement de code sans contrôle d'intégrité](https://cwe.mitre.org/data/definitions/494.html)
* [CWE-502 Désérialisation de données non fiables](https://cwe.mitre.org/data/definitions/502.html)
* [CWE-506 Code malveillant intégré](https://cwe.mitre.org/data/definitions/506.html)
* [CWE-509 Réplication de code malveillant (virus ou ver)](https://cwe.mitre.org/data/definitions/509.html)
* [CWE-565 Dépendance à des cookies sans validation ni contrôle d'intégrité](https://cwe.mitre.org/data/definitions/565.html)
* [CWE-784 Dépendance à des cookies sans validation ni contrôle d'intégrité dans une décision de sécurité](https://cwe.mitre.org/data/definitions/784.html)
* [CWE-829 Inclusion de fonctionnalités provenant d'une sphère de contrôle non fiable](https://cwe.mitre.org/data/definitions/829.html)
* [CWE-830 Inclusion de fonctionnalités web provenant d'une source non fiable](https://cwe.mitre.org/data/definitions/830.html)
* [CWE-915 Modification incorrectement contrôlée d'attributs d'objets déterminés dynamiquement](https://cwe.mitre.org/data/definitions/915.html)
* [CWE-926 Exportation incorrecte de composants d'une application Android](https://cwe.mitre.org/data/definitions/926.html)
