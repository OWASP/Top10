# A04:2025 Défaillances cryptographiques ![icône](../assets/TOP_10_Icons_Final_Crypto_Failures.png){: style="height:80px;width:80px" align="right"}

## Contexte

Cette faiblesse recule de deux places, de la 2e à la 4e. Elle porte sur les défaillances liées à l'absence de cryptographie, à une cryptographie insuffisamment robuste, à la fuite de clés cryptographiques et aux erreurs connexes. Trois des énumérations des faiblesses courantes (CWE) les plus fréquentes de ce risque concernent l'utilisation d'un générateur pseudo-aléatoire faible : *CWE-327 : Utilisation d'un algorithme cryptographique compromis ou risqué*, *CWE-331 : Entropie insuffisante*, *CWE-1241 : Utilisation d'un algorithme prévisible dans un générateur de nombres aléatoires* et *CWE-338 : Utilisation d'un générateur pseudo-aléatoire cryptographiquement faible (PRNG)*.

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
   <td>32
   </td>
   <td>13.77%
   </td>
   <td>3.80%
   </td>
   <td>100.00%
   </td>
   <td>47.74%
   </td>
   <td>7.23
   </td>
   <td>3.90
   </td>
   <td>1,665,348
   </td>
   <td>2,185
   </td>
  </tr>
</table>

## Description

De manière générale, toutes les données en transit doivent être chiffrées au [niveau transport](https://en.wikipedia.org/wiki/Transport_layer) ( [couche OSI](https://en.wikipedia.org/wiki/OSI_model) 4). Les obstacles qui existaient auparavant, comme les performances des processeurs et la gestion des clés privées et des certificats, sont désormais pris en charge par des processeurs dotés d'instructions destinées à accélérer le chiffrement (par exemple la [prise en charge d'AES](https://en.wikipedia.org/wiki/AES_instruction_set)). La gestion des clés privées et des certificats a également été simplifiée par des services comme [LetsEncrypt.org](https://LetsEncrypt.org), les grands fournisseurs cloud proposant des services de gestion des certificats encore plus étroitement intégrés à leurs plateformes.

Au-delà de la sécurisation de la couche transport, il est important de déterminer quelles données doivent être chiffrées au repos et quelles données nécessitent un chiffrement supplémentaire en transit (au [niveau applicatif](https://en.wikipedia.org/wiki/Application_layer), couche OSI 7). Par exemple, les mots de passe, numéros de carte bancaire, dossiers médicaux, informations personnelles et secrets métier nécessitent une protection supplémentaire, en particulier lorsque ces données relèvent de lois sur la protection de la vie privée, comme le Règlement général sur la protection des données de l'Union européenne (RGPD), ou de réglementations telles que la norme PCI Data Security Standard (PCI DSS). Pour toutes ces données, vérifiez les points suivants :

* d'anciens algorithmes ou protocoles cryptographiques faibles sont-ils utilisés par défaut ou dans du code ancien ?
* des clés cryptographiques par défaut sont-elles utilisées, des clés faibles sont-elles générées, les clés sont-elles réutilisées ou la gestion et la rotation appropriées des clés font-elles défaut ?
* des clés cryptographiques sont-elles enregistrées dans les dépôts de code source ?
* le chiffrement n'est-il pas imposé, par exemple parce que des directives ou en-têtes de sécurité HTTP (navigateur) sont absents ?
* le certificat serveur reçu et la chaîne de confiance sont-ils correctement validés ?
* les vecteurs d'initialisation sont-ils ignorés, réutilisés ou générés avec une sécurité insuffisante pour le mode de fonctionnement cryptographique ? Un mode de fonctionnement non sécurisé comme ECB est-il utilisé ? Le chiffrement est-il utilisé alors qu'un chiffrement authentifié serait plus approprié ?
* des mots de passe sont-ils utilisés comme clés cryptographiques en l'absence d'une fonction de dérivation de clé fondée sur un mot de passe ?
* une source d'aléa qui n'a pas été conçue pour répondre aux exigences cryptographiques est-elle utilisée ? Même si la bonne fonction est choisie, doit-elle être initialisée par le développeur et, dans ce cas, celui-ci a-t-il remplacé la fonction d'initialisation robuste intégrée par une graine dépourvue d'entropie ou de prévisibilité suffisante ?
* des fonctions de hachage obsolètes comme MD5 ou SHA1 sont-elles utilisées, ou des fonctions de hachage non cryptographiques sont-elles employées alors que des fonctions de hachage cryptographiques sont nécessaires ?
* des messages d'erreur cryptographiques ou des informations de canal auxiliaire peuvent-ils être exploités, par exemple sous la forme d'attaques par oracle de bourrage ?
* l'algorithme cryptographique peut-il être rétrogradé ou contourné ?

Voir les références ASVS : Cryptographie (V11), Communications sécurisées (V12) et Protection des données (V14).

## Comment s'en prémunir

Effectuez au minimum les opérations suivantes et consultez les références :

* classer et étiqueter les données traitées, stockées ou transmises par une application. Identifier les données sensibles selon les lois sur la protection de la vie privée, les exigences réglementaires ou les besoins métier ;
* stocker les clés les plus sensibles dans un HSM matériel ou cloud ;
* utiliser autant que possible des implémentations d'algorithmes cryptographiques reconnues et fiables ;
* ne pas stocker inutilement les données sensibles. Les supprimer dès que possible ou utiliser une tokenisation conforme à PCI DSS, voire une troncature. Les données qui ne sont pas conservées ne peuvent pas être volées ;
* s'assurer que toutes les données sensibles au repos sont chiffrées ;
* s'assurer que des algorithmes, protocoles et clés standard robustes et à jour sont en place, et utiliser une gestion appropriée des clés ;
* chiffrer toutes les données en transit avec des protocoles version 1.2 ou ultérieure de TLS uniquement, avec des chiffrements assurant la confidentialité persistante (FS), abandonner les chiffrements à chaînage de blocs (CBC) et prendre en charge les algorithmes d'échange de clés post-quantiques. Pour HTTPS, imposer le chiffrement à l'aide de HTTP Strict Transport Security (HSTS). Vérifier l'ensemble avec un outil ;
* désactiver la mise en cache des réponses contenant des données sensibles. Cela inclut la mise en cache dans votre CDN, votre serveur web et tout cache applicatif (par exemple Redis) ;
* appliquer les contrôles de sécurité requis selon la classification des données ;
* ne pas utiliser de protocoles non chiffrés tels que FTP et STARTTLS. Éviter d'utiliser SMTP pour transmettre des données confidentielles ;
* stocker les mots de passe à l'aide de fonctions de hachage adaptatives et salées, robustes, avec un facteur de coût (facteur de délai), telles qu'Argon2, yescrypt, scrypt ou PBKDF2-HMAC-SHA-512. Pour les systèmes anciens utilisant bcrypt, consulter l'[aide-mémoire OWASP sur le stockage des mots de passe](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) ;
* choisir les vecteurs d'initialisation en fonction du mode de fonctionnement. Cela peut nécessiter un CSPRNG (générateur pseudo-aléatoire cryptographiquement sûr). Pour les modes qui nécessitent un nonce, le vecteur d'initialisation (IV) n'a pas besoin d'un CSPRNG. Dans tous les cas, l'IV ne doit jamais être utilisé deux fois pour une même clé ;
* toujours utiliser un chiffrement authentifié plutôt qu'un simple chiffrement ;
* générer les clés de manière cryptographiquement aléatoire et les stocker en mémoire sous forme de tableaux d'octets. Si un mot de passe est utilisé, il doit être converti en clé au moyen d'une fonction appropriée de dérivation de clé à partir d'un mot de passe ;
* s'assurer qu'une source d'aléa cryptographique est utilisée lorsque cela est approprié et qu'elle n'a pas été initialisée de manière prévisible ou avec une faible entropie. La plupart des API modernes n'exigent pas que le développeur initialise le CSPRNG pour qu'il soit sûr ;
* éviter les fonctions cryptographiques, méthodes de construction de blocs et schémas de bourrage obsolètes, tels que MD5, SHA1, le mode de chaînage de blocs (CBC) et PKCS n° 1 v1.5 ;
* s'assurer que les paramètres et configurations respectent les exigences de sécurité en les faisant examiner par des spécialistes de la sécurité, par des outils conçus à cet effet, ou par les deux ;
* se préparer dès maintenant à la cryptographie post-quantique (PQC) ; consulter la référence de l'ENISA afin que les systèmes à haut risque soient sûrs au plus tard à la fin de 2030.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** un site n'utilise pas TLS pour toutes ses pages, ne l'impose pas ou prend en charge un chiffrement faible. Un attaquant surveille le trafic réseau (par exemple sur un réseau sans fil non sécurisé), rétrograde les connexions de HTTPS vers HTTP, intercepte les requêtes et vole le cookie de session de l'utilisateur. Il rejoue ensuite ce cookie et détourne la session (authentifiée) de l'utilisateur, ce qui lui permet d'accéder à ses données privées ou de les modifier. Au lieu de cela, il pourrait modifier toutes les données transportées, par exemple le destinataire d'un virement.

**Scénario n° 2 :** la base de données des mots de passe utilise des hachages non salés ou simples pour stocker les mots de passe de tout le monde. Une faille de téléversement de fichier permet à un attaquant de récupérer la base de données des mots de passe. Tous les hachages non salés peuvent être retrouvés à l'aide d'une table arc-en-ciel de hachages précalculés. Les hachages produits par des fonctions simples ou rapides peuvent être cassés par des GPU, même lorsqu'ils sont salés.

## Références

* [Contrôles proactifs OWASP : C2 : utiliser la cryptographie pour protéger les données](https://top10proactive.owasp.org/archive/2024/the-top-10/c2-crypto/)
* [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard) : [V11](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md), [V12](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md), [V14](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
* [Aide-mémoire OWASP : protection de la couche transport](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)
* [Aide-mémoire OWASP : protection de la vie privée des utilisateurs](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
* [Aide-mémoire OWASP : stockage des mots de passe](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
* [Aide-mémoire OWASP : stockage cryptographique](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
* [Aide-mémoire OWASP : HSTS](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
* [Guide de test OWASP : tests de la cryptographie faible](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/README)
* [ENISA : feuille de route de mise en œuvre coordonnée pour la transition vers la cryptographie post-quantique](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
* [La NIST publie les trois premières normes de chiffrement post-quantique finalisées](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)

## Liste des CWE associées

* [CWE-261 Encodage faible d'un mot de passe](https://cwe.mitre.org/data/definitions/261.html)
* [CWE-296 Suivi incorrect de la chaîne de confiance d'un certificat](https://cwe.mitre.org/data/definitions/296.html)
* [CWE-319 Transmission en clair d'informations sensibles](https://cwe.mitre.org/data/definitions/319.html)
* [CWE-320 Erreurs de gestion des clés (interdit)](https://cwe.mitre.org/data/definitions/320.html)
* [CWE-321 Utilisation d'une clé cryptographique codée en dur](https://cwe.mitre.org/data/definitions/321.html)
* [CWE-322 Échange de clés sans authentification de l'entité](https://cwe.mitre.org/data/definitions/322.html)
* [CWE-323 Réutilisation d'un nonce ou d'une paire de clés dans un chiffrement](https://cwe.mitre.org/data/definitions/323.html)
* [CWE-324 Utilisation d'une clé après sa date d'expiration](https://cwe.mitre.org/data/definitions/324.html)
* [CWE-325 Étape cryptographique requise manquante](https://cwe.mitre.org/data/definitions/325.html)
* [CWE-326 Robustesse de chiffrement insuffisante](https://cwe.mitre.org/data/definitions/326.html)
* [CWE-327 Utilisation d'un algorithme cryptographique compromis ou risqué](https://cwe.mitre.org/data/definitions/327.html)
* [CWE-328 Hachage à sens unique réversible](https://cwe.mitre.org/data/definitions/328.html)
* [CWE-329 Absence d'IV aléatoire avec le mode CBC](https://cwe.mitre.org/data/definitions/329.html)
* [CWE-330 Utilisation de valeurs insuffisamment aléatoires](https://cwe.mitre.org/data/definitions/330.html)
* [CWE-331 Entropie insuffisante](https://cwe.mitre.org/data/definitions/331.html)
* [CWE-332 Entropie insuffisante dans un PRNG](https://cwe.mitre.org/data/definitions/332.html)
* [CWE-334 Espace réduit de valeurs aléatoires](https://cwe.mitre.org/data/definitions/334.html)
* [CWE-335 Utilisation incorrecte des graines dans un générateur pseudo-aléatoire (PRNG)](https://cwe.mitre.org/data/definitions/335.html)
* [CWE-336 Même graine dans un générateur pseudo-aléatoire (PRNG)](https://cwe.mitre.org/data/definitions/336.html)
* [CWE-337 Graine prévisible dans un générateur pseudo-aléatoire (PRNG)](https://cwe.mitre.org/data/definitions/337.html)
* [CWE-338 Utilisation d'un générateur pseudo-aléatoire cryptographiquement faible (PRNG)](https://cwe.mitre.org/data/definitions/338.html)
* [CWE-340 Génération de nombres ou d'identifiants prévisibles](https://cwe.mitre.org/data/definitions/340.html)
* [CWE-342 Valeur exacte prévisible à partir de valeurs précédentes](https://cwe.mitre.org/data/definitions/342.html)
* [CWE-347 Vérification incorrecte d'une signature cryptographique](https://cwe.mitre.org/data/definitions/347.html)
* [CWE-523 Transport non protégé des identifiants](https://cwe.mitre.org/data/definitions/523.html)
* [CWE-757 Sélection d'un algorithme moins sécurisé lors de la négociation (« rétrogradation d'algorithme »)](https://cwe.mitre.org/data/definitions/757.html)
* [CWE-759 Utilisation d'un hachage à sens unique sans sel](https://cwe.mitre.org/data/definitions/759.html)
* [CWE-760 Utilisation d'un hachage à sens unique avec un sel prévisible](https://cwe.mitre.org/data/definitions/760.html)
* [CWE-780 Utilisation de l'algorithme RSA sans OAEP](https://cwe.mitre.org/data/definitions/780.html)
* [CWE-916 Utilisation d'un hachage de mot de passe avec un effort de calcul insuffisant](https://cwe.mitre.org/data/definitions/916.html)
* [CWE-1240 Utilisation d'une primitive cryptographique avec une implémentation risquée](https://cwe.mitre.org/data/definitions/1240.html)
* [CWE-1241 Utilisation d'un algorithme prévisible dans un générateur de nombres aléatoires](https://cwe.mitre.org/data/definitions/1241.html)
