# A07:2025 Défaillances de l'authentification ![icône](../assets/TOP_10_Icons_Final_Identification_and_Authentication_Failures.png){: style="height:80px;width:80px" align="right"}

## Contexte

Les défaillances de l'authentification conservent leur 7e place, avec un léger changement de nom destiné à mieux refléter les 36 CWE de cette catégorie. Malgré les bénéfices des frameworks standardisés, cette catégorie a conservé son rang de 2021. Parmi les CWE notables figurent *CWE-259 : Utilisation d'un mot de passe codé en dur*, *CWE-297 : Validation incorrecte d'un certificat avec discordance d'hôte*, *CWE-287 : Authentification incorrecte*, *CWE-384 : Fixation de session* et *CWE-798 : Utilisation d'identifiants codés en dur*.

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
   <td>36
   </td>
   <td>15.80%
   </td>
   <td>2.92%
   </td>
   <td>100.00%
   </td>
   <td>37.14%
   </td>
   <td>7.69
   </td>
   <td>4.44
   </td>
   <td>1,120,673
   </td>
   <td>7,147
   </td>
  </tr>
</table>

## Description

Cette vulnérabilité est présente lorsqu'un attaquant parvient à tromper un système pour qu'il reconnaisse comme légitime un utilisateur invalide ou incorrect. Il peut exister des faiblesses d'authentification si l'application :

* autorise les attaques automatisées telles que le credential stuffing, dans lesquelles l'attaquant dispose d'une liste de noms d'utilisateur et de mots de passe valides issus d'une compromission. Plus récemment, ce type d'attaque s'est étendu aux attaques par mot de passe hybride, ou password spraying, dans lesquelles l'attaquant utilise des variantes ou des incréments des identifiants divulgués pour obtenir un accès, par exemple en essayant `Password1!`, `Password2!`, `Password3!`, etc. ;
* autorise les attaques par force brute ou d'autres attaques automatisées et scriptées qui ne sont pas rapidement bloquées ;
* autorise des mots de passe par défaut, faibles ou connus, tels que « Password1 » ou le nom d'utilisateur « admin » associé au mot de passe « admin » ;
* permet aux utilisateurs de créer de nouveaux comptes avec des identifiants déjà connus comme compromis ;
* utilise des processus faibles ou inefficaces de récupération d'identifiants et de mots de passe oubliés, tels que des « réponses fondées sur des connaissances », qui ne peuvent pas être sécurisés ;
* utilise des magasins de données contenant des mots de passe en clair, chiffrés ou hachés faiblement (voir [A04:2025 - Défaillances cryptographiques](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/)) ;
* ne dispose pas d'une authentification multifacteur, ou celle-ci est inefficace ;
* autorise l'utilisation de solutions de repli faibles ou inefficaces lorsque l'authentification multifacteur n'est pas disponible ;
* expose l'identifiant de session dans l'URL, un champ masqué ou un autre emplacement non sécurisé accessible au client ;
* réutilise le même identifiant de session après une connexion réussie ;
* n'invalide pas correctement les sessions utilisateur ou les jetons d'authentification (principalement les jetons d'authentification unique, ou SSO) lors de la déconnexion ou après une période d'inactivité ;
* ne vérifie pas correctement la portée et l'audience prévue des identifiants fournis.

## Comment s'en prémunir

* Lorsque cela est possible, implémenter et imposer l'utilisation de l'authentification multifacteur afin de prévenir le credential stuffing automatisé, les attaques par force brute et la réutilisation d'identifiants volés.
* Lorsque cela est possible, encourager et permettre l'utilisation de gestionnaires de mots de passe afin d'aider les utilisateurs à faire de meilleurs choix.
* Ne pas livrer ni déployer de solution avec des identifiants par défaut, en particulier pour les utilisateurs administrateurs.
* Implémenter des contrôles des mots de passe faibles, par exemple en comparant les mots de passe nouveaux ou modifiés à la liste des 10 000 pires mots de passe.
* Lors de la création d'un compte et de la modification d'un mot de passe, vérifier les listes d'identifiants connus comme compromis (par exemple avec [haveibeenpwned.com](https://haveibeenpwned.com)).
* Aligner les politiques de longueur, de complexité et de rotation des mots de passe sur les [recommandations du NIST 800-63b, section 5.1.1](https://pages.nist.gov/800-63-3/sp800-63b.html#:~:text=5.1.1%20Memorized%20Secrets) relatives aux secrets mémorisés, ou sur d'autres politiques modernes fondées sur des preuves.
* Ne pas imposer aux personnes de changer régulièrement leur mot de passe, sauf en cas de suspicion de compromission. En cas de suspicion de compromission, imposer immédiatement une réinitialisation des mots de passe.
* S'assurer que l'inscription, la récupération des identifiants et les chemins d'accès aux API sont protégés contre les attaques d'énumération de comptes en utilisant le même message pour tous les résultats (« Nom d'utilisateur ou mot de passe invalide. »).
* Limiter les tentatives de connexion échouées ou augmenter progressivement leur délai, en veillant à ne pas créer de scénario de déni de service. Journaliser tous les échecs et alerter les administrateurs lorsqu'une attaque par credential stuffing, par force brute ou une autre attaque est détectée ou soupçonnée.
* Utiliser un gestionnaire de sessions intégré, sécurisé et côté serveur, qui génère après la connexion un nouvel identifiant de session aléatoire à forte entropie. Les identifiants de session ne doivent pas figurer dans l'URL ; ils doivent être stockés de manière sécurisée dans un cookie sécurisé et invalidés après la déconnexion, l'expiration pour inactivité et l'expiration absolue.
* Dans l'idéal, utiliser un système préfabriqué et fiable pour gérer l'authentification, l'identité et les sessions. Transférer ce risque lorsque cela est possible en achetant et en utilisant un système renforcé et bien testé.
* Vérifier l'utilisation prévue des identifiants fournis ; par exemple, pour les JWT, valider les revendications `aud`, `iss` et les portées.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** le credential stuffing, qui consiste à utiliser des listes de couples de noms d'utilisateur et de mots de passe connus, est désormais une attaque très courante. Plus récemment, on a constaté que les attaquants « incrémentaient » ou ajustaient autrement les mots de passe en fonction de comportements humains courants. Par exemple, ils transforment `Winter2025` en `Winter2026`, ou `ILoveMyDog6` en `ILoveMyDog7` ou `ILoveMyDog5`. Cet ajustement des tentatives de mot de passe est appelé attaque hybride par credential stuffing ou attaque par password spraying et peut être encore plus efficace que la version traditionnelle. Si une application n'implémente pas de défenses contre les menaces automatisées (force brute, scripts ou bots) ou contre le credential stuffing, elle peut servir d'oracle de mots de passe permettant de déterminer si les identifiants sont valides et d'obtenir un accès non autorisé.

**Scénario n° 2 :** la plupart des attaques d'authentification réussies sont dues à l'utilisation persistante des mots de passe comme unique facteur d'authentification. Autrefois considérées comme de bonnes pratiques, la rotation des mots de passe et les exigences de complexité encouragent les utilisateurs à réutiliser leurs mots de passe et à en choisir de faibles. Il est recommandé aux organisations d'abandonner ces pratiques conformément au NIST 800-63 et d'imposer l'authentification multifacteur sur tous les systèmes importants.

**Scénario n° 3 :** les délais d'expiration des sessions applicatives ne sont pas correctement implémentés. Un utilisateur accède à une application depuis un ordinateur public et, au lieu de sélectionner « se déconnecter », ferme simplement l'onglet du navigateur et s'en va. Autre exemple : une session SSO (Single Sign-On) ne peut pas être fermée par une déconnexion unique (SLO, Single Logout). Une seule connexion vous ouvre par exemple votre messagerie, votre système documentaire et votre outil de discussion, mais la déconnexion ne concerne que le système courant. Si un attaquant utilise le même navigateur après que la victime pense s'être correctement déconnectée, alors qu'elle reste authentifiée auprès de certaines applications, il peut accéder à son compte. Le même problème peut se produire dans les bureaux et les entreprises lorsqu'une application sensible n'a pas été correctement fermée et qu'un collègue dispose temporairement d'un accès à l'ordinateur déverrouillé.

## Références

* [Aide-mémoire OWASP sur l'authentification](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
* [Pratiques de codage sécurisé OWASP](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/stable/en/01-introduction/05-introduction)

## Liste des CWE associées

* [CWE-258 Mot de passe vide dans un fichier de configuration](https://cwe.mitre.org/data/definitions/258.html)
* [CWE-259 Utilisation d'un mot de passe codé en dur](https://cwe.mitre.org/data/definitions/259.html)
* [CWE-287 Authentification incorrecte](https://cwe.mitre.org/data/definitions/287.html)
* [CWE-288 Contournement de l'authentification par un chemin ou canal alternatif](https://cwe.mitre.org/data/definitions/288.html)
* [CWE-289 Contournement de l'authentification par un autre nom](https://cwe.mitre.org/data/definitions/289.html)
* [CWE-290 Contournement de l'authentification par usurpation](https://cwe.mitre.org/data/definitions/290.html)
* [CWE-291 Dépendance à une adresse IP pour l'authentification](https://cwe.mitre.org/data/definitions/291.html)
* [CWE-293 Utilisation du champ Referer pour l'authentification](https://cwe.mitre.org/data/definitions/293.html)
* [CWE-294 Contournement de l'authentification par capture-rejeu](https://cwe.mitre.org/data/definitions/294.html)
* [CWE-295 Validation incorrecte d'un certificat](https://cwe.mitre.org/data/definitions/295.html)
* [CWE-297 Validation incorrecte d'un certificat avec discordance d'hôte](https://cwe.mitre.org/data/definitions/297.html)
* [CWE-298 Validation incorrecte d'un certificat avec discordance d'hôte](https://cwe.mitre.org/data/definitions/298.html)
* [CWE-299 Validation incorrecte d'un certificat avec discordance d'hôte](https://cwe.mitre.org/data/definitions/299.html)
* [CWE-300 Canal accessible par une entité qui n'est pas un point d'extrémité](https://cwe.mitre.org/data/definitions/300.html)
* [CWE-302 Contournement de l'authentification par des données supposées immuables](https://cwe.mitre.org/data/definitions/302.html)
* [CWE-303 Implémentation incorrecte d'un algorithme d'authentification](https://cwe.mitre.org/data/definitions/303.html)
* [CWE-304 Étape critique manquante dans l'authentification](https://cwe.mitre.org/data/definitions/304.html)
* [CWE-305 Contournement de l'authentification par une faiblesse primaire](https://cwe.mitre.org/data/definitions/305.html)
* [CWE-306 Authentification manquante pour une fonction critique](https://cwe.mitre.org/data/definitions/306.html)
* [CWE-307 Restriction incorrecte des tentatives d'authentification excessives](https://cwe.mitre.org/data/definitions/307.html)
* [CWE-308 Utilisation d'une authentification à facteur unique](https://cwe.mitre.org/data/definitions/308.html)
* [CWE-309 Utilisation d'un système de mots de passe pour l'authentification primaire](https://cwe.mitre.org/data/definitions/309.html)
* [CWE-346 Erreur de validation de l'origine](https://cwe.mitre.org/data/definitions/346.html)
* [CWE-350 Dépendance à la résolution DNS inverse pour une action critique pour la sécurité](https://cwe.mitre.org/data/definitions/350.html)
* [CWE-384 Fixation de session](https://cwe.mitre.org/data/definitions/384.html)
* [CWE-521 Exigences faibles pour les mots de passe](https://cwe.mitre.org/data/definitions/521.html)
* [CWE-613 Expiration insuffisante de session](https://cwe.mitre.org/data/definitions/613.html)
* [CWE-620 Changement de mot de passe non vérifié](https://cwe.mitre.org/data/definitions/620.html)
* [CWE-640 Mécanisme faible de récupération d'un mot de passe oublié](https://cwe.mitre.org/data/definitions/640.html)
* [CWE-798 Utilisation d'identifiants codés en dur](https://cwe.mitre.org/data/definitions/798.html)
* [CWE-940 Vérification incorrecte de la source d'un canal de communication](https://cwe.mitre.org/data/definitions/940.html)
* [CWE-941 Destination incorrectement spécifiée dans un canal de communication](https://cwe.mitre.org/data/definitions/941.html)
* [CWE-1390 Authentification faible](https://cwe.mitre.org/data/definitions/1390.html)
* [CWE-1391 Utilisation d'identifiants faibles](https://cwe.mitre.org/data/definitions/1391.html)
* [CWE-1392 Utilisation d'identifiants par défaut](https://cwe.mitre.org/data/definitions/1392.html)
* [CWE-1393 Utilisation d'un mot de passe par défaut](https://cwe.mitre.org/data/definitions/1393.html)
