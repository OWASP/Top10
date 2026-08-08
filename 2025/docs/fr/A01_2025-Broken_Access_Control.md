# A01:2025 Contrôles d'accès défaillants ![icône](../assets/TOP_10_Icons_Final_Broken_Access_Control.png){: style="height:80px;width:80px" align="right"}

## Contexte

Conservant sa première place dans le Top 10, 100 % des applications testées présentaient une forme quelconque de contrôle d'accès défaillant. Parmi les CWE notables figurent *CWE-200 : Exposition d'informations sensibles à un acteur non autorisé*, *CWE-201 : Exposition d'informations sensibles par les données envoyées*, *CWE-918 : Falsification de requête côté serveur (SSRF)* et *CWE-352 : Falsification de requête intersites (CSRF)*. Cette catégorie présente le plus grand nombre d'occurrences dans les données communiquées et le deuxième plus grand nombre de CVE associés.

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
   <td>40
   </td>
   <td>20.15%
   </td>
   <td>3.74%
   </td>
   <td>100.00%
   </td>
   <td>42.93%
   </td>
   <td>7.04
   </td>
   <td>3.84
   </td>
   <td>1,839,701
   </td>
   <td>32,654
   </td>
  </tr>
</table>

## Description

Le contrôle d'accès applique une politique empêchant les utilisateurs d'agir au-delà des permissions qui leur sont destinées. Les défaillances entraînent généralement la divulgation, la modification ou la destruction non autorisée de tout ou partie des données, ou l'exécution d'une fonction métier au-delà des limites de l'utilisateur. Les vulnérabilités courantes de contrôle d'accès comprennent notamment :

* la violation du principe du moindre privilège, aussi appelée refus par défaut : l'accès devrait être accordé uniquement pour certaines fonctionnalités, certains rôles ou certains utilisateurs, mais il est disponible pour tout le monde ;
* le contournement des vérifications de contrôle d'accès par modification de l'URL (altération des paramètres ou navigation forcée), de l'état interne de l'application ou de la page HTML, ou par l'utilisation d'un outil d'attaque qui modifie les requêtes d'API ;
* la possibilité de consulter ou de modifier le compte d'une autre personne en fournissant son identifiant unique (références directes d'objets non sécurisées) ;
* une API accessible sans contrôles d'accès pour les méthodes POST, PUT et DELETE ;
* l'élévation de privilèges : agir en tant qu'utilisateur sans être connecté, ou obtenir des privilèges supérieurs à ceux attendus pour l'utilisateur connecté (par exemple un accès administrateur) ;
* la manipulation des métadonnées, par exemple la relecture ou l'altération d'un jeton de contrôle d'accès JSON Web Token (JWT), la modification d'un cookie ou d'un champ masqué pour élever les privilèges, ou l'exploitation de l'invalidation des JWT ;
* une mauvaise configuration de CORS autorisant l'accès à l'API depuis des origines non autorisées ou non fiables ;
* la navigation forcée (deviner des URL) vers des pages authentifiées en tant qu'utilisateur non authentifié, ou vers des pages privilégiées en tant qu'utilisateur standard.

## Comment s'en prémunir

Le contrôle d'accès n'est efficace que lorsqu'il est implémenté dans du code serveur de confiance ou dans des API serverless, où l'attaquant ne peut pas modifier la vérification du contrôle d'accès ni les métadonnées.

* À l'exception des ressources publiques, refuser l'accès par défaut.
* Implémenter les mécanismes de contrôle d'accès une seule fois et les réutiliser dans toute l'application, notamment en réduisant l'utilisation du partage de ressources entre origines (CORS).
* Les modèles de contrôle d'accès doivent imposer la propriété des enregistrements plutôt que permettre aux utilisateurs de créer, lire, modifier ou supprimer n'importe quel enregistrement.
* Les exigences propres aux limites métier de l'application doivent être imposées par les modèles du domaine.
* Désactiver l'énumération des répertoires du serveur web et vérifier que les métadonnées de fichiers (par exemple `.git`) et les fichiers de sauvegarde ne sont pas présents dans les racines web.
* Journaliser les échecs de contrôle d'accès et alerter les administrateurs lorsque cela est pertinent (par exemple en cas d'échecs répétés).
* Mettre en place une limitation du débit des accès aux API et aux contrôleurs afin de réduire les dommages causés par les outils d'attaque automatisés.
* Les identifiants de session avec état doivent être invalidés côté serveur après la déconnexion. Les jetons JWT sans état doivent avoir une durée de vie courte afin de réduire la fenêtre d'opportunité d'un attaquant. Pour les JWT de plus longue durée, envisager d'utiliser des jetons d'actualisation et de suivre les normes OAuth pour révoquer l'accès.
* Utiliser des boîtes à outils ou des modèles éprouvés qui fournissent des contrôles d'accès simples et déclaratifs.

Les développeurs et le personnel chargé de l'assurance qualité doivent inclure le contrôle d'accès fonctionnel dans leurs tests unitaires et d'intégration.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** l'application utilise des données non vérifiées dans un appel SQL qui accède aux informations d'un compte :

```
pstmt.setString(1, request.getParameter("acct"));
ResultSet results = pstmt.executeQuery( );
```

Un attaquant peut simplement modifier le paramètre `acct` du navigateur pour envoyer le numéro de compte de son choix. S'il n'est pas correctement vérifié, l'attaquant peut accéder au compte de n'importe quel utilisateur.

```
https://example.com/app/accountInfo?acct=notmyacct
```

**Scénario n° 2 :** un attaquant force simplement les navigateurs à cibler des URL. L'accès à la page d'administration nécessite des droits d'administrateur.

```
https://example.com/app/getappInfo
https://example.com/app/admin_getappInfo
```

Si un utilisateur non authentifié peut accéder à l'une ou l'autre de ces pages, il s'agit d'une faille. Si un utilisateur qui n'est pas administrateur peut accéder à la page d'administration, il s'agit également d'une faille.

**Scénario n° 3 :** une application place tous ses contrôles d'accès dans son interface frontale. Même si l'attaquant ne peut pas accéder à `https://example.com/app/admin_getappInfo` en raison du code JavaScript exécuté dans le navigateur, il peut exécuter simplement :

```
$ curl https://example.com/app/admin_getappInfo
```

depuis la ligne de commande.

## Références

* [Contrôles proactifs OWASP : C1 : implémenter le contrôle d'accès](https://top10proactive.owasp.org/archive/2024/the-top-10/c1-accesscontrol/)
* [OWASP Application Security Verification Standard : V8 Autorisation](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md)
* [Guide de test OWASP : tests d'autorisation](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/README)
* [Aide-mémoire OWASP : autorisation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
* [PortSwigger : exploiter une mauvaise configuration de CORS](https://portswigger.net/blog/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)
* [OAuth : révoquer l'accès](https://www.oauth.com/oauth2-servers/listing-authorizations/revoking-access/)

## Liste des CWE associées

* [CWE-22 Limitation incorrecte d'un nom de chemin vers un répertoire restreint (« traversée de chemin »)](https://cwe.mitre.org/data/definitions/22.html)
* [CWE-23 Traversée de chemin relative](https://cwe.mitre.org/data/definitions/23.html)
* [CWE-36 Traversée de chemin absolue](https://cwe.mitre.org/data/definitions/36.html)
* [CWE-59 Résolution incorrecte d'un lien avant l'accès au fichier (« suivi de lien »)](https://cwe.mitre.org/data/definitions/59.html)
* [CWE-61 Suivi d'un lien symbolique (symlink) UNIX](https://cwe.mitre.org/data/definitions/61.html)
* [CWE-65 Lien physique Windows](https://cwe.mitre.org/data/definitions/65.html)
* [CWE-200 Exposition d'informations sensibles à un acteur non autorisé](https://cwe.mitre.org/data/definitions/200.html)
* [CWE-201 Exposition d'informations sensibles par les données envoyées](https://cwe.mitre.org/data/definitions/201.html)
* [CWE-219 Stockage d'un fichier contenant des données sensibles sous la racine web](https://cwe.mitre.org/data/definitions/219.html)
* [CWE-276 Permissions par défaut incorrectes](https://cwe.mitre.org/data/definitions/276.html)
* [CWE-281 Conservation incorrecte des permissions](https://cwe.mitre.org/data/definitions/281.html)
* [CWE-282 Gestion incorrecte de la propriété](https://cwe.mitre.org/data/definitions/282.html)
* [CWE-283 Propriété non vérifiée](https://cwe.mitre.org/data/definitions/283.html)
* [CWE-284 Contrôle d'accès incorrect](https://cwe.mitre.org/data/definitions/284.html)
* [CWE-285 Autorisation incorrecte](https://cwe.mitre.org/data/definitions/285.html)
* [CWE-352 Falsification de requête intersites (CSRF)](https://cwe.mitre.org/data/definitions/352.html)
* [CWE-359 Exposition d'informations personnelles privées à un acteur non autorisé](https://cwe.mitre.org/data/definitions/359.html)
* [CWE-377 Fichier temporaire non sécurisé](https://cwe.mitre.org/data/definitions/377.html)
* [CWE-379 Création d'un fichier temporaire dans un répertoire aux permissions non sécurisées](https://cwe.mitre.org/data/definitions/379.html)
* [CWE-402 Transmission de ressources privées vers un nouvel espace (« fuite de ressource »)](https://cwe.mitre.org/data/definitions/402.html)
* [CWE-424 Protection incorrecte d'un chemin alternatif](https://cwe.mitre.org/data/definitions/424.html)
* [CWE-425 Requête directe (« navigation forcée »)](https://cwe.mitre.org/data/definitions/425.html)
* [CWE-441 Utilisation involontaire d'un proxy ou d'un intermédiaire (« adjoint confus »)](https://cwe.mitre.org/data/definitions/441.html)
* [CWE-497 Exposition d'informations sensibles sur le système à une sphère de contrôle non autorisée](https://cwe.mitre.org/data/definitions/497.html)
* [CWE-538 Insertion d'informations sensibles dans un fichier ou répertoire accessible de l'extérieur](https://cwe.mitre.org/data/definitions/538.html)
* [CWE-540 Inclusion d'informations sensibles dans le code source](https://cwe.mitre.org/data/definitions/540.html)
* [CWE-548 Exposition d'informations par l'énumération d'un répertoire](https://cwe.mitre.org/data/definitions/548.html)
* [CWE-552 Fichiers ou répertoires accessibles à des parties externes](https://cwe.mitre.org/data/definitions/552.html)
* [CWE-566 Contournement de l'autorisation par une clé primaire SQL contrôlée par l'utilisateur](https://cwe.mitre.org/data/definitions/566.html)
* [CWE-601 Redirection d'URL vers un site non fiable (« redirection ouverte »)](https://cwe.mitre.org/data/definitions/601.html)
* [CWE-615 Inclusion d'informations sensibles dans des commentaires du code source](https://cwe.mitre.org/data/definitions/615.html)
* [CWE-639 Contournement de l'autorisation par une clé contrôlée par l'utilisateur](https://cwe.mitre.org/data/definitions/639.html)
* [CWE-668 Exposition d'une ressource au mauvais espace](https://cwe.mitre.org/data/definitions/668.html)
* [CWE-732 Attribution incorrecte d'une permission à une ressource critique](https://cwe.mitre.org/data/definitions/732.html)
* [CWE-749 Méthode ou fonction dangereuse exposée](https://cwe.mitre.org/data/definitions/749.html)
* [CWE-862 Autorisation manquante](https://cwe.mitre.org/data/definitions/862.html)
* [CWE-863 Autorisation incorrecte](https://cwe.mitre.org/data/definitions/863.html)
* [CWE-918 Falsification de requête côté serveur (SSRF)](https://cwe.mitre.org/data/definitions/918.html)
* [CWE-922 Stockage non sécurisé d'informations sensibles](https://cwe.mitre.org/data/definitions/922.html)
* [CWE-1275 Cookie sensible avec attribut SameSite incorrect](https://cwe.mitre.org/data/definitions/1275.html)
