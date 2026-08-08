# A02:2025 Mauvaise configuration de sécurité ![icône](../assets/TOP_10_Icons_Final_Security_Misconfiguration.png){: style="height:80px;width:80px" align="right"}

## Contexte

Passant de la 5e place dans l'édition précédente à la 2e, 100 % des applications testées présentaient une forme quelconque de mauvaise configuration, avec un taux d'incidence moyen de 3,00 % et plus de 719 000 occurrences d'une énumération des faiblesses courantes (CWE) dans cette catégorie de risque. Alors que les logiciels deviennent de plus en plus configurables, il n'est pas surprenant de voir cette catégorie progresser. Parmi les CWE notables figurent *CWE-16 : Configuration* et *CWE-611 : Restriction incorrecte d'une référence à une entité externe XML (XXE)*.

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
   <td>16
   </td>
   <td>27.70%
   </td>
   <td>3.00%
   </td>
   <td>100.00%
   </td>
   <td>52.35%
   </td>
   <td>7.96
   </td>
   <td>3.97
   </td>
   <td>719,084
   </td>
   <td>1,375
   </td>
  </tr>
</table>

## Description

Une mauvaise configuration de sécurité signifie qu'un système, une application ou un service cloud est configuré incorrectement du point de vue de la sécurité, ce qui crée des vulnérabilités.

L'application peut être vulnérable si :

* le renforcement de sécurité approprié fait défaut sur une partie quelconque de la pile applicative, ou si les permissions des services cloud sont mal configurées ;
* des fonctionnalités inutiles sont activées ou installées (par exemple des ports, services, pages, comptes, frameworks de test ou privilèges inutiles) ;
* les comptes par défaut et leurs mots de passe sont toujours activés et inchangés ;
* il n'existe pas de configuration centralisée pour intercepter les messages d'erreur excessifs. La gestion des erreurs révèle alors des traces de pile ou des messages trop informatifs aux utilisateurs ;
* pour les systèmes mis à niveau, les dernières fonctionnalités de sécurité sont désactivées ou ne sont pas configurées de manière sécurisée ;
* la compatibilité ascendante est privilégiée à l'excès, ce qui conduit à une configuration non sécurisée ;
* les paramètres de sécurité des serveurs d'applications, frameworks applicatifs (par exemple Struts, Spring, ASP.NET), bibliothèques, bases de données, etc. ne sont pas définis sur des valeurs sécurisées ;
* le serveur n'envoie pas d'en-têtes ou de directives de sécurité, ou ceux-ci ne sont pas définis sur des valeurs sécurisées.

Sans processus concerté et reproductible de renforcement de la configuration de sécurité des applications, les systèmes sont davantage exposés aux risques.

## Comment s'en prémunir

Des processus d'installation sécurisés doivent être mis en place, notamment :

* un processus de renforcement reproductible permettant de déployer rapidement et facilement un autre environnement correctement verrouillé. Les environnements de développement, d'assurance qualité et de production doivent tous être configurés de manière identique, avec des identifiants différents dans chaque environnement. Ce processus doit être automatisé afin de réduire l'effort nécessaire à la mise en place d'un nouvel environnement sécurisé ;
* une plateforme minimale sans fonctionnalité, composant, documentation ou exemple inutile. Supprimer ou ne pas installer les fonctionnalités et frameworks inutilisés ;
* une tâche de revue et de mise à jour des configurations liées à toutes les notes, mises à jour et correctifs de sécurité dans le cadre du processus de gestion des correctifs (voir [A03 :2025 - Défaillances de la chaîne d'approvisionnement logicielle](A03_2025-Software_Supply_Chain_Failures.md)). Vérifier les permissions du stockage cloud (par exemple celles d'un compartiment S3) ;
* une architecture applicative segmentée assurant une séparation efficace et sécurisée entre les composants ou les locataires, au moyen de la segmentation, de la conteneurisation ou de groupes de sécurité cloud (ACL) ;
* l'envoi de directives de sécurité aux clients, par exemple des en-têtes de sécurité ;
* un processus automatisé permettant de vérifier l'efficacité des configurations et des paramètres dans tous les environnements ;
* l'ajout proactif d'une configuration centralisée pour intercepter les messages d'erreur excessifs en secours ;
* si ces vérifications ne sont pas automatisées, une vérification manuelle au moins annuelle ;
* l'utilisation de la fédération d'identité, d'identifiants à courte durée de vie ou de mécanismes d'accès fondés sur les rôles fournis par la plateforme sous-jacente, plutôt que l'intégration de clés statiques ou de secrets dans le code, les fichiers de configuration ou les pipelines.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** le serveur d'application contient des applications d'exemple qui n'ont pas été supprimées du serveur de production. Ces applications d'exemple présentent des failles de sécurité connues que les attaquants utilisent pour compromettre le serveur. Supposons que l'une de ces applications soit la console d'administration et que les comptes par défaut n'aient pas été modifiés. L'attaquant se connecte alors avec le mot de passe par défaut et prend le contrôle du serveur.

**Scénario n° 2 :** l'énumération des répertoires n'est pas désactivée sur le serveur. Un attaquant découvre qu'il peut simplement lister les répertoires. Il trouve et télécharge les classes Java compilées, qu'il décompile et rétro-ingénierie afin d'en examiner le code. Il découvre ensuite une grave faille de contrôle d'accès dans l'application.

**Scénario n° 3 :** la configuration du serveur d'application autorise le renvoi aux utilisateurs de messages d'erreur détaillés, tels que des traces de pile. Cela peut exposer des informations sensibles ou des faiblesses sous-jacentes, par exemple des versions de composants connues pour être vulnérables.

**Scénario n° 4 :** un fournisseur de services cloud (CSP) définit par défaut des permissions de partage ouvertes à Internet. Les données sensibles stockées dans le cloud peuvent ainsi être consultées.

## Références

* [Guide de test OWASP : gestion de la configuration](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README)
* [Guide de test OWASP : tests des codes d'erreur](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling)
* [Application Security Verification Standard V13 : configuration](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x22-V13-Configuration.md)
* [Guide NIST sur le renforcement général des serveurs](https://csrc.nist.gov/publications/detail/sp/800-123/final)
* [Guides et référentiels de configuration de sécurité CIS](https://www.cisecurity.org/cis-benchmarks/)
* [Découverte et énumération des compartiments Amazon S3](https://blog.websecurify.com/2017/10/aws-s3-bucket-discovery.html)
* ScienceDirect : mauvaise configuration de sécurité

## Liste des CWE associées

* [CWE-5 Mauvaise configuration J2EE : transmission de données sans chiffrement](https://cwe.mitre.org/data/definitions/5.html)
* [CWE-11 Mauvaise configuration ASP.NET : création d'un binaire de débogage](https://cwe.mitre.org/data/definitions/11.html)
* [CWE-13 Mauvaise configuration ASP.NET : mot de passe dans un fichier de configuration](https://cwe.mitre.org/data/definitions/13.html)
* [CWE-15 Contrôle externe d'un paramètre système ou de configuration](https://cwe.mitre.org/data/definitions/15.html)
* [CWE-16 Configuration](https://cwe.mitre.org/data/definitions/16.html)
* [CWE-260 Mot de passe dans un fichier de configuration](https://cwe.mitre.org/data/definitions/260.html)
* [CWE-315 Stockage en clair d'informations sensibles dans un cookie](https://cwe.mitre.org/data/definitions/315.html)
* [CWE-489 Code actif de débogage](https://cwe.mitre.org/data/definitions/489.html)
* [CWE-526 Exposition d'informations sensibles par des variables d'environnement](https://cwe.mitre.org/data/definitions/526.html)
* [CWE-547 Utilisation de constantes codées en dur et pertinentes pour la sécurité](https://cwe.mitre.org/data/definitions/547.html)
* [CWE-611 Restriction incorrecte d'une référence à une entité externe XML](https://cwe.mitre.org/data/definitions/611.html)
* [CWE-614 Cookie sensible dans une session HTTPS sans attribut « Secure »](https://cwe.mitre.org/data/definitions/614.html)
* [CWE-776 Restriction incorrecte des références récursives d'entités dans les DTD (« expansion d'entité XML »)](https://cwe.mitre.org/data/definitions/776.html)
* [CWE-942 Politique inter-domaines permissive avec des domaines non fiables](https://cwe.mitre.org/data/definitions/942.html)
* [CWE-1004 Cookie sensible sans indicateur « HttpOnly »](https://cwe.mitre.org/data/definitions/1004.html)
* [CWE-1174 Mauvaise configuration ASP.NET : validation incorrecte du modèle](https://cwe.mitre.org/data/definitions/1174.html)
