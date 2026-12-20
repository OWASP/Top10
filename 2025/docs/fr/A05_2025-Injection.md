# A05:2025 Injection ![icône](../assets/TOP_10_Icons_Final_Injection.png){: style="height:80px;width:80px" align="right"}

## Contexte

L'injection recule de deux places, de la 3e à la 5e place, tout en conservant sa position relative à A04:2025 - Défaillances cryptographiques et A06:2025 - Conception non sécurisée. L'injection est l'une des catégories les plus testées : 100 % des applications testées l'ont été pour une forme quelconque d'injection. Elle possède le plus grand nombre de CVE de toutes les catégories, avec 37 CWE dans cette catégorie. L'injection comprend les scripts intersites (fréquence élevée et impact faible), avec plus de 30 000 CVE, et les injections SQL (fréquence faible et impact élevé), avec plus de 14 000 CVE. Le nombre très important de CVE signalés pour la CWE-79, Neutralisation incorrecte des entrées lors de la génération d'une page web (« scripts intersites »), fait baisser l'impact moyen pondéré de cette catégorie.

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
   <td>37
   </td>
   <td>13.77%
   </td>
   <td>3.08%
   </td>
   <td>100.00%
   </td>
   <td>42.93%
   </td>
   <td>7.15
   </td>
   <td>4.32
   </td>
   <td>1,404,249
   </td>
   <td>62,445
   </td>
  </tr>
</table>

## Description

Une vulnérabilité d'injection est une faille applicative qui permet d'envoyer une entrée utilisateur non fiable à un interpréteur (par exemple un navigateur, une base de données ou la ligne de commande) et de faire exécuter par cet interpréteur une partie de cette entrée en tant que commandes.

Une application est vulnérable aux attaques lorsque :

* les données fournies par l'utilisateur ne sont pas validées, filtrées ou nettoyées par l'application ;
* des requêtes dynamiques ou des appels non paramétrés, sans échappement adapté au contexte, sont utilisés directement dans l'interpréteur ;
* des données non nettoyées sont utilisées dans des paramètres de recherche d'un mapping objet-relationnel (ORM) pour extraire d'autres enregistrements sensibles ;
* des données potentiellement hostiles sont utilisées ou concaténées directement. La requête SQL ou la commande contient alors à la fois la structure et les données malveillantes dans des requêtes, commandes ou procédures stockées dynamiques.

Parmi les injections les plus courantes figurent les injections SQL, NoSQL, de commandes système, de mapping objet-relationnel (ORM), LDAP et de langage d'expression (EL) ou de bibliothèque de navigation dans les graphes d'objets (OGNL). Le concept est identique pour tous les interpréteurs. La détection est optimale lorsqu'elle combine la revue du code source et les tests automatisés (y compris le fuzzing) de tous les paramètres, en-têtes, URL, cookies et entrées de données JSON, SOAP et XML. L'ajout d'outils de test de sécurité des applications statiques (SAST), dynamiques (DAST) et interactifs (IAST) au pipeline CI/CD peut également aider à identifier les failles d'injection avant le déploiement en production.

Une catégorie apparentée de vulnérabilités d'injection est devenue courante dans les LLM. Elle est traitée séparément dans l'[OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/), plus précisément dans [LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

## Comment s'en prémunir

Le meilleur moyen de prévenir les injections consiste à séparer les données des commandes et des requêtes :

* l'option privilégiée consiste à utiliser une API sûre qui évite entièrement l'interpréteur, fournit une interface paramétrée ou permet de migrer vers des outils de mapping objet-relationnel (ORM) ;
**Remarque :** même paramétrées, les procédures stockées peuvent toujours introduire une injection SQL si PL/SQL ou T-SQL concatène les requêtes et les données, ou exécute des données hostiles avec `EXECUTE IMMEDIATE` ou `exec()`.

Lorsque la séparation des données et des commandes est impossible, vous pouvez réduire les risques avec les techniques suivantes :

* utiliser une validation positive des entrées côté serveur. Il ne s'agit pas d'une défense complète, car de nombreuses applications nécessitent des caractères spéciaux, notamment dans les zones de texte ou les API d'applications mobiles ;
* pour les requêtes dynamiques restantes, échapper les caractères spéciaux à l'aide de la syntaxe d'échappement propre à l'interpréteur concerné ;
**Remarque :** les structures SQL telles que les noms de tables, les noms de colonnes, etc. ne peuvent pas être échappées ; les noms de structures fournis par l'utilisateur sont donc dangereux. Il s'agit d'un problème fréquent dans les logiciels de génération de rapports.

**Avertissement :** ces techniques nécessitent d'analyser et d'échapper des chaînes complexes, ce qui les rend sujettes aux erreurs et peu robustes face aux changements mineurs du système sous-jacent.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** une application utilise des données non fiables pour construire l'appel SQL vulnérable suivant :

```
String query = "SELECT * FROM accounts WHERE custID='" + request.getParameter("id") + "'";
```

Un attaquant modifie dans son navigateur la valeur du paramètre `id` afin d'envoyer : `' OR '1'='1`. Par exemple :

```
http://example.com/app/accountView?id=' OR '1'='1
```

Cela modifie le sens de la requête, qui renvoie tous les enregistrements de la table des comptes. Des attaques plus dangereuses pourraient modifier ou supprimer des données, voire invoquer des procédures stockées.

**Scénario n° 2 :** la confiance aveugle d'une application dans les frameworks peut entraîner des requêtes qui restent vulnérables. Par exemple, le langage de requête Hibernate (HQL) :

```
Query HQLQuery = session.createQuery("FROM accounts WHERE custID='" + request.getParameter("id") + "'");
```

Un attaquant fournit : `' OR custID IS NOT NULL OR custID='`. Il contourne ainsi le filtre et récupère tous les comptes. Même si HQL possède moins de fonctions dangereuses que le SQL brut, il permet toujours un accès non autorisé aux données lorsque l'entrée utilisateur est concaténée aux requêtes.

**Scénario n° 3 :** une application transmet directement une entrée utilisateur à une commande du système d'exploitation :

```
String cmd = "nslookup " + request.getParameter("domain");
Runtime.getRuntime().exec(cmd);
```

Un attaquant fournit `example.com; cat /etc/passwd` afin d'exécuter des commandes arbitraires sur le serveur.

## Références

* [Contrôles proactifs OWASP : accès sécurisé aux bases de données](https://owasp.org/www-project-proactive-controls/v3/en/c3-secure-database)
* [OWASP ASVS : V5 Validation et encodage des entrées](https://owasp.org/www-project-application-security-verification-standard)
* [Guide de test OWASP : injection SQL](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection), [injection de commandes](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection) et [injection ORM](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.7-Testing_for_ORM_Injection)
* [Aide-mémoire OWASP : prévention des injections](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
* [Aide-mémoire OWASP : prévention des injections SQL](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
* [Aide-mémoire OWASP : prévention des injections en Java](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet_in_Java.html)
* [Aide-mémoire OWASP : paramétrage des requêtes](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
* [Menaces automatisées contre les applications web OWASP – OAT-014](https://owasp.org/www-project-automated-threats-to-web-applications/)
* [PortSwigger : injection de modèles côté serveur](https://portswigger.net/kb/issues/00101080_serversidetemplateinjection)
* [Awesome Fuzzing : liste de ressources de fuzzing](https://github.com/secfigo/Awesome-Fuzzing)

## Liste des CWE associées

* [CWE-20 Validation incorrecte des entrées](https://cwe.mitre.org/data/definitions/20.html)
* [CWE-74 Neutralisation incorrecte d'éléments spéciaux dans une sortie utilisée par un composant en aval (« injection »)](https://cwe.mitre.org/data/definitions/74.html)
* [CWE-76 Neutralisation incorrecte d'éléments spéciaux équivalents](https://cwe.mitre.org/data/definitions/76.html)
* [CWE-77 Neutralisation incorrecte d'éléments spéciaux utilisés dans une commande (« injection de commandes »)](https://cwe.mitre.org/data/definitions/77.html)
* [CWE-78 Neutralisation incorrecte d'éléments spéciaux utilisés dans une commande système (« injection de commandes système »)](https://cwe.mitre.org/data/definitions/78.html)
* [CWE-79 Neutralisation incorrecte des entrées lors de la génération d'une page web (« scripts intersites »)](https://cwe.mitre.org/data/definitions/79.html)
* [CWE-80 Neutralisation incorrecte des balises HTML liées aux scripts dans une page web (XSS de base)](https://cwe.mitre.org/data/definitions/80.html)
* [CWE-83 Neutralisation incorrecte d'un script dans les attributs d'une page web](https://cwe.mitre.org/data/definitions/83.html)
* [CWE-86 Neutralisation incorrecte de caractères invalides dans les identifiants des pages web](https://cwe.mitre.org/data/definitions/86.html)
* [CWE-88 Neutralisation incorrecte des séparateurs d'arguments dans une commande (« injection d'arguments »)](https://cwe.mitre.org/data/definitions/88.html)
* [CWE-89 Neutralisation incorrecte d'éléments spéciaux utilisés dans une commande SQL (« injection SQL »)](https://cwe.mitre.org/data/definitions/89.html)
* [CWE-90 Neutralisation incorrecte d'éléments spéciaux utilisés dans une requête LDAP (« injection LDAP »)](https://cwe.mitre.org/data/definitions/90.html)
* [CWE-91 Injection XML (aussi appelée injection XPath aveugle)](https://cwe.mitre.org/data/definitions/91.html)
* [CWE-93 Neutralisation incorrecte de séquences CRLF (« injection CRLF »)](https://cwe.mitre.org/data/definitions/93.html)
* [CWE-94 Contrôle incorrect de la génération de code (« injection de code »)](https://cwe.mitre.org/data/definitions/94.html)
* [CWE-95 Neutralisation incorrecte de directives dans du code évalué dynamiquement (« injection eval »)](https://cwe.mitre.org/data/definitions/95.html)
* [CWE-96 Neutralisation incorrecte de directives dans du code enregistré statiquement (« injection de code statique »)](https://cwe.mitre.org/data/definitions/96.html)
* [CWE-97 Neutralisation incorrecte des inclusions côté serveur (SSI) dans une page web](https://cwe.mitre.org/data/definitions/97.html)
* [CWE-98 Contrôle incorrect du nom de fichier pour une instruction Include/Require dans un programme PHP (« inclusion de fichier distant PHP »)](https://cwe.mitre.org/data/definitions/98.html)
* [CWE-99 Contrôle incorrect des identifiants de ressources (« injection de ressource »)](https://cwe.mitre.org/data/definitions/99.html)
* [CWE-103 Struts : définition incomplète de la méthode validate()](https://cwe.mitre.org/data/definitions/103.html)
* [CWE-104 Struts : le bean de formulaire n'étend pas la classe de validation](https://cwe.mitre.org/data/definitions/104.html)
* [CWE-112 Validation XML manquante](https://cwe.mitre.org/data/definitions/112.html)
* [CWE-113 Neutralisation incorrecte des séquences CRLF dans les en-têtes HTTP (« division de réponse HTTP »)](https://cwe.mitre.org/data/definitions/113.html)
* [CWE-114 Contrôle des processus](https://cwe.mitre.org/data/definitions/114.html)
* [CWE-115 Mauvaise interprétation de la sortie](https://cwe.mitre.org/data/definitions/115.html)
* [CWE-116 Encodage ou échappement incorrect de la sortie](https://cwe.mitre.org/data/definitions/116.html)
* [CWE-129 Validation incorrecte de l'index d'un tableau](https://cwe.mitre.org/data/definitions/129.html)
* [CWE-159 Gestion incorrecte de l'utilisation invalide d'éléments spéciaux](https://cwe.mitre.org/data/definitions/159.html)
* [CWE-470 Utilisation d'une entrée contrôlée de l'extérieur pour sélectionner des classes ou du code (« réflexion non sécurisée »)](https://cwe.mitre.org/data/definitions/470.html)
* [CWE-493 Variable publique critique sans modificateur final](https://cwe.mitre.org/data/definitions/493.html)
* [CWE-500 Champ statique public non marqué final](https://cwe.mitre.org/data/definitions/500.html)
* [CWE-564 Injection SQL : Hibernate](https://cwe.mitre.org/data/definitions/564.html)
* [CWE-610 Référence contrôlée de l'extérieur vers une ressource d'un autre espace](https://cwe.mitre.org/data/definitions/610.html)
* [CWE-643 Neutralisation incorrecte de données dans des expressions XPath (« injection XPath »)](https://cwe.mitre.org/data/definitions/643.html)
* [CWE-644 Neutralisation incorrecte d'en-têtes HTTP pour la syntaxe des scripts](https://cwe.mitre.org/data/definitions/644.html)
* [CWE-917 Neutralisation incorrecte d'éléments spéciaux utilisés dans une instruction de langage d'expression (« injection de langage d'expression »)](https://cwe.mitre.org/data/definitions/917.html)
