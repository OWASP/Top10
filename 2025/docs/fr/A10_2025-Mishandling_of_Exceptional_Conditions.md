# A10:2025 Mauvaise gestion des conditions exceptionnelles ![icône](../assets/TOP_10_Icons_Final_Mishandling_of_Exceptional_Conditions.png){: style="height:80px;width:80px" align="right"}

## Contexte

La mauvaise gestion des conditions exceptionnelles est une nouvelle catégorie pour 2025. Elle contient 24 CWE et porte sur la gestion incorrecte des erreurs, les erreurs logiques, les échecs par ouverture et d'autres situations liées aux conditions anormales que les systèmes peuvent rencontrer. Certaines CWE de cette catégorie étaient auparavant associées à la mauvaise qualité du code. Cela nous semblait trop général ; à notre avis, cette catégorie plus précise fournit de meilleures recommandations.

Parmi les CWE notables de cette catégorie figurent : *CWE-209 : génération d'un message d'erreur contenant des informations sensibles*, *CWE-234 : échec de la gestion d'un paramètre manquant*, *CWE-274 : gestion incorrecte de privilèges insuffisants*, *CWE-476 : déréférencement d'un pointeur NULL* et *CWE-636 : absence d'échec sécurisé (« échec par ouverture »)*.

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
   <td>24
   </td>
   <td>20.67%
   </td>
   <td>2.95%
   </td>
   <td>100.00%
   </td>
   <td>37.95%
   </td>
   <td>7.11
   </td>
   <td>3.81
   </td>
   <td>769,581
   </td>
   <td>3,416
   </td>
  </tr>
</table>

## Description

La mauvaise gestion des conditions exceptionnelles dans un logiciel se produit lorsque les programmes ne parviennent pas à prévenir, détecter et traiter des situations inhabituelles et imprévisibles, ce qui entraîne des plantages, des comportements inattendus et parfois des vulnérabilités. Cela peut correspondre à un ou plusieurs des trois échecs suivants : l'application n'empêche pas une situation inhabituelle de se produire, elle ne reconnaît pas cette situation au moment où elle se produit et/ou elle y répond mal ou pas du tout par la suite.

Les conditions exceptionnelles peuvent être causées par une validation des entrées absente, mauvaise ou incomplète, par une gestion des erreurs tardive et de haut niveau au lieu d'être effectuée dans les fonctions où les erreurs se produisent, ou par des états inattendus de l'environnement tels que des problèmes de mémoire, de privilèges ou de réseau, une gestion incohérente des exceptions ou des exceptions qui ne sont pas gérées du tout, laissant le système entrer dans un état inconnu et imprévisible. Chaque fois qu'une application ne sait pas quelle instruction exécuter ensuite, une condition exceptionnelle a été mal gérée. Les erreurs et exceptions difficiles à détecter peuvent menacer la sécurité de toute l'application pendant longtemps.

De nombreuses vulnérabilités peuvent apparaître lorsque nous gérons mal les conditions exceptionnelles, notamment des bugs logiques, des dépassements, des conditions de course, des transactions frauduleuses ou des problèmes de mémoire, d'état, de ressources, de temps, d'authentification et d'autorisation. Ces types de vulnérabilités peuvent nuire à la confidentialité, à la disponibilité et/ou à l'intégrité d'un système ou de ses données. Les attaquants exploitent la gestion défaillante des erreurs d'une application pour tirer parti de cette vulnérabilité.

## Comment s'en prémunir

Pour gérer correctement une condition exceptionnelle, nous devons planifier ces situations (nous attendre au pire). Nous devons « intercepter » chaque erreur système possible directement à l'endroit où elle se produit, puis la gérer, c'est-à-dire effectuer une action utile pour résoudre le problème et garantir que nous récupérons de l'incident. Cette gestion doit notamment comprendre le déclenchement d'une erreur (pour informer l'utilisateur de manière compréhensible), la journalisation de l'événement et l'émission d'une alerte si cela est justifié. Nous devons également disposer d'un gestionnaire global d'exceptions au cas où un élément nous aurait échappé. Dans l'idéal, nous devrions aussi disposer d'outils ou de fonctionnalités de surveillance et d'observabilité qui suivent les erreurs répétées ou les tendances indiquant une attaque en cours, et qui peuvent déclencher une réponse, une défense ou un blocage. Cela peut nous aider à bloquer et à traiter les scripts et les bots qui ciblent les faiblesses de notre gestion des erreurs.

Intercepter et gérer les conditions exceptionnelles garantit que l'infrastructure sous-jacente de nos programmes n'est pas laissée seule face à des situations imprévisibles. Si vous êtes au milieu d'une transaction, quelle qu'elle soit, il est extrêmement important d'annuler chaque partie de la transaction et de recommencer (ce que l'on appelle également un échec par fermeture). Tenter de récupérer une transaction en cours est souvent à l'origine d'erreurs irrécupérables.

Dans la mesure du possible, ajoutez des limitations de débit, quotas de ressources, mécanismes de limitation et autres limites afin d'empêcher les conditions exceptionnelles de se produire en premier lieu. Rien dans les technologies de l'information ne devrait être illimité, car cela entraîne un manque de résilience applicative, des dénis de service, des attaques par force brute réussies et des factures cloud extraordinaires.

Demandez-vous si des erreurs identiques et répétées, au-delà d'un certain débit, devraient uniquement être produites sous forme de statistiques indiquant leur nombre et la période concernée. Ces informations doivent être ajoutées au message original afin de ne pas perturber la journalisation et la surveillance automatisées ; voir [A09:2025 - Défaillances de la journalisation et des alertes de sécurité](A09_2025-Security_Logging_and_Alerting_Failures.md).

En complément, nous voudrons inclure une validation stricte des entrées (avec nettoyage ou échappement des caractères potentiellement dangereux que nous devons accepter), ainsi qu'une gestion *centralisée* des erreurs, de la journalisation, de la surveillance et des alertes, et un gestionnaire global d'exceptions. Une application ne devrait pas disposer de plusieurs fonctions pour gérer les conditions exceptionnelles : cela doit être réalisé au même endroit et de la même manière à chaque fois. Nous devons également définir des exigences de sécurité du projet pour toutes les recommandations de cette section, effectuer des activités de modélisation des menaces et/ou de revue de conception sécurisée pendant la phase de conception des projets, réaliser des revues de code ou des analyses statiques et exécuter des tests de résistance, de performance et d'intrusion sur le système final.

Si possible, toute votre organisation devrait gérer les conditions exceptionnelles de la même manière, car cela facilite la revue et l'audit du code à la recherche d'erreurs dans ce contrôle de sécurité important.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** l'épuisement des ressources dû à une mauvaise gestion des conditions exceptionnelles (déni de service) peut se produire si l'application intercepte des exceptions lors du téléversement de fichiers, mais ne libère pas correctement les ressources ensuite. Chaque nouvelle exception laisse des ressources verrouillées ou indisponibles jusqu'à ce que toutes les ressources soient épuisées.

**Scénario n° 2 :** une exposition de données sensibles due à une gestion incorrecte ou à des erreurs de base de données révèle l'erreur système complète à l'utilisateur. L'attaquant continue de provoquer des erreurs afin d'utiliser les informations sensibles du système pour construire une meilleure attaque par injection SQL. Les données sensibles des messages d'erreur utilisateur servent à la reconnaissance.

**Scénario n° 3 :** la corruption d'état dans des transactions financières peut être causée par un attaquant qui interrompt une transaction en plusieurs étapes au moyen de perturbations réseau. Imaginons l'ordre suivant : débiter le compte utilisateur, créditer le compte destinataire, journaliser la transaction. Si le système n'annule pas correctement l'ensemble de la transaction (échec par fermeture) lorsqu'une erreur survient en cours de route, l'attaquant pourrait vider le compte de l'utilisateur ou exploiter une condition de course pour envoyer plusieurs fois de l'argent au destinataire.

## Références

OWASP MASVS‑RESILIENCE

* [Aide-mémoire OWASP : journalisation](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
* [Aide-mémoire OWASP : gestion des erreurs](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
* [OWASP Application Security Verification Standard (ASVS) : V16.5 gestion des erreurs](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling)
* [Guide de test OWASP : 4.8.1 tests de gestion des erreurs](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling)
* [Bonnes pratiques pour les exceptions (Microsoft, .NET)](https://learn.microsoft.com/en-us/dotnet/standard/exceptions/best-practices-for-exceptions)
* [Clean Code et l'art de la gestion des exceptions (Toptal)](https://www.toptal.com/developers/abap/clean-code-and-art-of-exception-handling)
* [Règles générales de gestion des erreurs (Google for Developers)](https://developers.google.com/tech-writing/error-messages/error-handling)
* [Exemple réel de mauvaise gestion d'une condition exceptionnelle](https://www.firstreference.com/blog/human-error-and-internal-control-failures-cause-us62m-fine/)

## Liste des CWE associées

* [CWE-209 Génération d'un message d'erreur contenant des informations sensibles](https://cwe.mitre.org/data/definitions/209.html)
* [CWE-215 Insertion d'informations sensibles dans du code de débogage](https://cwe.mitre.org/data/definitions/215.html)
* [CWE-234 Échec de la gestion d'un paramètre manquant](https://cwe.mitre.org/data/definitions/234.html)
* [CWE-235 Gestion incorrecte de paramètres supplémentaires](https://cwe.mitre.org/data/definitions/235.html)
* [CWE-248 Exception non interceptée](https://cwe.mitre.org/data/definitions/248.html)
* [CWE-252 Valeur de retour non vérifiée](https://cwe.mitre.org/data/definitions/252.html)
* [CWE-274 Gestion incorrecte de privilèges insuffisants](https://cwe.mitre.org/data/definitions/274.html)
* [CWE-280 Gestion incorrecte de permissions ou privilèges insuffisants](https://cwe.mitre.org/data/definitions/280.html)
* [CWE-369 Division par zéro](https://cwe.mitre.org/data/definitions/369.html)
* [CWE-390 Détection d'une condition d'erreur sans action](https://cwe.mitre.org/data/definitions/390.html)
* [CWE-391 Condition d'erreur non vérifiée](https://cwe.mitre.org/data/definitions/391.html)
* [CWE-394 Code d'état ou valeur de retour inattendu](https://cwe.mitre.org/data/definitions/394.html)
* [CWE-396 Déclaration d'interception d'une exception générique](https://cwe.mitre.org/data/definitions/396.html)
* [CWE-397 Déclaration de levée d'une exception générique](https://cwe.mitre.org/data/definitions/397.html)
* [CWE-460 Nettoyage incorrect lors du déclenchement d'une exception](https://cwe.mitre.org/data/definitions/460.html)
* [CWE-476 Déréférencement d'un pointeur NULL](https://cwe.mitre.org/data/definitions/476.html)
* [CWE-478 Cas par défaut manquant dans une expression conditionnelle multiple](https://cwe.mitre.org/data/definitions/478.html)
* [CWE-484 Instruction break omise dans un switch](https://cwe.mitre.org/data/definitions/484.html)
* [CWE-550 Message d'erreur généré par le serveur contenant des informations sensibles](https://cwe.mitre.org/data/definitions/550.html)
* [CWE-636 Absence d'échec sécurisé (« échec par ouverture »)](https://cwe.mitre.org/data/definitions/636.html)
* [CWE-703 Vérification ou gestion incorrecte de conditions exceptionnelles](https://cwe.mitre.org/data/definitions/703.html)
* [CWE-754 Vérification incorrecte de conditions inhabituelles ou exceptionnelles](https://cwe.mitre.org/data/definitions/754.html)
* [CWE-755 Gestion incorrecte de conditions exceptionnelles](https://cwe.mitre.org/data/definitions/755.html)
* [CWE-756 Page d'erreur personnalisée manquante](https://cwe.mitre.org/data/definitions/756.html)
