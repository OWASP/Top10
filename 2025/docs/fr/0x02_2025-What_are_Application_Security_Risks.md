# Quels sont les risques liés à la sécurité des applications ?

Les attaquants peuvent emprunter de nombreux chemins différents dans votre application pour nuire à votre activité ou à votre organisation. Chacun de ces chemins constitue un risque potentiel qui doit être étudié.

![Schéma du calcul](../assets/2025-algorithm-diagram.png)

<table>
  <tr>
   <td>
    <strong>Acteurs de la menace</strong>
   </td>
   <td>
    <strong>Vecteurs<br> d'attaque</strong>
   </td>
   <td>
    <strong>Exploitabilité</strong>
   </td>
   <td>
    <strong>Probabilité d'absence de<br> contrôles de sécurité</strong>
   </td>
   <td>
    <strong>Impacts<br> techniques</strong>
   </td>
   <td>
    <strong>Impacts<br> métier</strong>
   </td>
  </tr>
  <tr>
   <td>
    <strong>Selon l'environnement,<br> dynamique selon la situation</strong>
   </td>
   <td>
    <strong>Selon l'exposition de<br> l'application (par environnement)</strong>
   </td>
   <td>
    <strong>Exploitabilité moyenne<br> pondérée</strong>
   </td>
   <td>
    <strong>Contrôles manquants<br> selon le taux d'incidence moyen,<br> pondéré par la couverture</strong>
   </td>
   <td>
    <strong>Impact moyen pondéré</strong>
   </td>
   <td>
    <strong>Selon le métier</strong>
   </td>
  </tr>
</table>

Dans notre évaluation du risque, nous avons pris en compte les paramètres universels que sont l'exploitabilité, la probabilité moyenne d'absence de contrôles de sécurité pour une faiblesse et ses impacts techniques.

Chaque organisation est unique, tout comme les acteurs de la menace qui la ciblent, leurs objectifs et l'impact d'une compromission. Si une organisation d'intérêt public utilise un système de gestion de contenu (CMS) pour diffuser des informations publiques, tandis qu'un système de santé utilise exactement le même CMS pour des dossiers médicaux sensibles, les acteurs de la menace et les impacts métier peuvent être très différents pour un même logiciel. Il est essentiel de comprendre le risque pour votre organisation en fonction de l'exposition de l'application, des acteurs de la menace pertinents selon la situation (attaques ciblées ou non ciblées, activité et localisation) et des impacts métier propres à l'organisation.

## Utilisation des données pour sélectionner et classer les catégories

En 2017, nous avons sélectionné les catégories selon le taux d'incidence pour déterminer la probabilité, puis nous les avons classées à la suite de discussions de l'équipe fondées sur plusieurs décennies d'expérience en matière d'exploitabilité, de détectabilité (également une probabilité) et d'impact technique. En 2021, nous avons utilisé les données d'exploitabilité et d'impact (technique) issues des scores CVSSv2 et CVSSv3 de la National Vulnerability Database (NVD). Pour 2025, nous avons poursuivi la même méthodologie que celle créée en 2021.

Nous avons téléchargé OWASP Dependency-Check et extrait les scores CVSS d'exploitabilité et d'impact, regroupés par CWE correspondante. Cela a nécessité beaucoup de recherches et d'efforts : tous les CVE disposent de scores CVSSv2, mais cette version comporte des défauts que CVSSv3 est censée corriger. Après une certaine date, tous les CVE se voient également attribuer un score CVSSv3. En outre, les plages de scores et les formules ont été mises à jour entre CVSSv2 et CVSSv3.

Dans CVSSv2, l'exploitabilité et l'impact (technique) pouvaient tous deux atteindre 10,0, mais la formule les ramenait à 60 % pour l'exploitabilité et à 40 % pour l'impact. Dans CVSSv3, le maximum théorique était limité à 6,0 pour l'exploitabilité et à 4,0 pour l'impact. Une fois la pondération prise en compte, le score d'impact a augmenté en moyenne de près d'un point et demi dans CVSSv3, tandis que l'exploitabilité a diminué en moyenne de près d'un demi-point lors de notre analyse du Top 10 2021.

Il existe environ 175 000 enregistrements de CVE associés à des CWE dans la National Vulnerability Database (NVD), extraits d'OWASP Dependency-Check, contre 125 000 en 2021. De plus, 643 CWE uniques sont associées à des CVE, contre 241 en 2021. Parmi les quelque 220 000 CVE extraits, 160 000 possédaient des scores CVSS v2, 156 000 des scores CVSS v3 et 6 000 des scores CVSS v4. De nombreux CVE possèdent plusieurs scores, ce qui explique que leur total dépasse 220 000.

Pour le Top 10 2025, nous avons calculé les scores moyens d'exploitabilité et d'impact de la manière suivante. Nous avons regroupé par CWE tous les CVE disposant de scores CVSS et pondéré les scores d'exploitabilité et d'impact selon le pourcentage de la population disposant de CVSSv3, ainsi que selon la population restante disposant de scores CVSSv2, afin d'obtenir une moyenne globale. Nous avons associé ces moyennes aux CWE du jeu de données pour les utiliser comme scores d'exploitabilité et d'impact (technique) dans l'autre moitié de l'équation du risque.

Pourquoi ne pas utiliser CVSS v4.0, pourriez-vous demander ? Parce que l'algorithme de notation a été fondamentalement modifié et ne fournit plus aussi facilement les scores d'*exploitabilité* ou d'*impact* que CVSSv2 et CVSSv3. Nous tenterons de trouver un moyen d'utiliser la notation CVSS v4.0 dans les prochaines versions du Top 10, mais nous n'avons pas pu déterminer une méthode à temps pour l'édition 2025.

Pour le taux d'incidence, nous avons calculé le pourcentage d'applications vulnérables à chaque CWE parmi la population testée par une organisation pendant une période donnée. Rappelons que nous n'utilisons pas la fréquence (c'est-à-dire le nombre de fois où un problème apparaît dans une application) : nous nous intéressons au pourcentage d'applications de la population dans lesquelles chaque CWE a été détectée.

Pour la couverture, nous considérons le pourcentage d'applications testées par l'ensemble des organisations pour une CWE donnée. Plus la couverture calculée est élevée, plus il est probable que le taux d'incidence soit exact, puisque la taille de l'échantillon est plus représentative de la population.

La formule utilisée pour cette édition est similaire à celle de 2021, avec quelques changements de pondération :

`(Taux d'incidence maximal % * 1000) + (Couverture maximale % * 100) + (Exploitabilité moyenne * 10) + (Impact moyen * 20) + (Total des occurrences / 10000) = Score de risque`

Les scores calculés allaient de 621,60 pour la catégorie Contrôles d'accès défaillants à 271,08 pour Erreurs de gestion de la mémoire.

Ce système n'est pas parfait, mais il est utile pour classer les catégories de risques.

Un autre défi croissant tient à la définition d'une « application ». À mesure que le secteur adopte des architectures différentes, composées de microservices et d'autres implémentations plus petites qu'une application traditionnelle, les calculs deviennent plus difficiles. Par exemple, si une organisation teste des dépôts de code, qu'entend-elle par application ? Comme avec l'évolution de CVSSv4, la prochaine édition du Top 10 devra peut-être ajuster l'analyse et la notation pour tenir compte d'un secteur en constante évolution.

## Facteurs liés aux données

Des facteurs liés aux données sont indiqués pour chacune des catégories du Top 10. Voici leur signification :

**CWE associées :** nombre de CWE associées à une catégorie par l'équipe du Top 10.

**Taux d'incidence :** pourcentage d'applications vulnérables à cette CWE parmi la population testée par l'organisation pour l'année concernée.

**Exploitabilité pondérée :** sous-score d'exploitabilité des scores CVSSv2 et CVSSv3 attribués aux CVE associés à des CWE, normalisé et ramené à une échelle de 10 points.

**Impact pondéré :** sous-score d'impact des scores CVSSv2 et CVSSv3 attribués aux CVE associés à des CWE, normalisé et ramené à une échelle de 10 points.

**Couverture (des tests) :** pourcentage d'applications testées par toutes les organisations pour une CWE donnée.

**Total des occurrences :** nombre total d'applications dans lesquelles les CWE associées à une catégorie ont été trouvées.

**Total des CVE :** nombre total de CVE dans la base NVD qui ont été associés aux CWE elles-mêmes associées à une catégorie.

**Formule :** `(Taux d'incidence maximal % * 1000) + (Couverture maximale % * 100) + (Exploitabilité moyenne * 10) + (Impact moyen * 20) + (Total des occurrences / 10000) = Score de risque`
