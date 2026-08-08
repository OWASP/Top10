# Mettre en place un programme moderne de sécurité des applications

Les éditions du Top 10 de l'OWASP sont des documents de sensibilisation destinés à attirer l'attention sur les risques les plus critiques du sujet traité. Elles ne constituent pas une liste exhaustive, mais seulement un point de départ. Dans les éditions précédentes, nous avons recommandé de commencer par mettre en place un programme de sécurité des applications afin d'éviter ces risques et bien d'autres. Cette section explique comment démarrer et construire un programme moderne de sécurité des applications.

Si vous disposez déjà d'un programme de sécurité des applications, envisagez d'en évaluer la maturité à l'aide de [l'OWASP SAMM (Software Assurance Maturity Model)](https://owasp.org/www-project-samm/) ou du DSOMM (DevSecOps Maturity Model). Ces modèles de maturité sont complets et détaillés ; ils peuvent vous aider à déterminer où concentrer vos efforts pour développer et faire mûrir votre programme. Notez qu'il n'est pas nécessaire de tout mettre en œuvre dans OWASP SAMM ou DSOMM pour faire du bon travail : ces modèles sont destinés à vous guider et à vous proposer de nombreuses options. Ils ne fixent pas des standards inatteignables et ne décrivent pas des programmes hors de portée financière. Leur ampleur vise à vous fournir de nombreuses idées et possibilités.

Si vous démarrez un programme de zéro, ou si OWASP SAMM ou DSOMM vous semblent actuellement « trop ambitieux » pour votre équipe, consultez les recommandations suivantes.

### 1. Mettre en place une approche de portefeuille fondée sur le risque

* Identifiez les besoins de protection de votre portefeuille d'applications du point de vue métier. Cette démarche doit notamment tenir compte des lois sur la protection de la vie privée et des autres réglementations applicables à l'actif de données à protéger.

* Établissez un [modèle commun d'évaluation du risque](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology) comportant un ensemble cohérent de facteurs de probabilité et d'impact reflétant la tolérance au risque de votre organisation.

* Mesurez et hiérarchisez en conséquence toutes vos applications et vos API. Ajoutez les résultats à votre [base de données de gestion de configuration (CMDB)](https://de.wikipedia.org/wiki/Configuration_Management_Database).

* Définissez des lignes directrices d'assurance afin de déterminer correctement la couverture et le niveau de rigueur requis.

### 2. S'appuyer sur un socle solide

* Définissez un ensemble ciblé de politiques et de normes qui fournit une base de sécurité des applications à respecter par toutes les équipes de développement.

* Définissez un ensemble commun de contrôles de sécurité réutilisables qui complètent ces politiques et normes et fournissent des recommandations de conception et de développement sur leur utilisation.

* Établissez un programme de formation à la sécurité des applications, obligatoire et adapté aux différents rôles et sujets liés au développement.

### 3. Intégrer la sécurité aux processus existants

* Définissez et intégrez les activités de mise en œuvre et de vérification sécurisées aux processus existants de développement et d'exploitation.

* Ces activités comprennent la modélisation des menaces, la conception sécurisée et sa revue, le codage sécurisé et la revue de code, les tests d'intrusion et la remédiation.

* Mettez à disposition des experts et des services d'accompagnement afin d'aider les équipes de développement et de projet à réussir.

* Examinez votre cycle de vie actuel du développement des systèmes ainsi que toutes les activités, tous les outils, toutes les politiques et tous les processus de sécurité logicielle, puis documentez-les.

* Pour tout nouveau logiciel, ajoutez une ou plusieurs activités de sécurité à chaque phase du cycle de vie du développement des systèmes (SDLC). Nous proposons ci-dessous de nombreuses suggestions. Assurez-vous de réaliser ces nouvelles activités pour chaque nouveau projet ou initiative logicielle : vous saurez ainsi que chaque nouveau logiciel sera livré avec un niveau de sécurité acceptable pour votre organisation.

* Sélectionnez vos activités de manière à ce que le produit final respecte un niveau de risque acceptable pour votre organisation.

* Pour les logiciels existants, parfois appelés logiciels hérités, prévoyez un plan de maintenance formel. Consultez ci-dessous la section « Exploitation et gestion des changements » pour trouver des idées permettant de maintenir la sécurité des applications.

### 4. Former à la sécurité des applications

* Envisagez de lancer un programme de référents sécurité, ou un programme général de formation à la sécurité pour vos développeurs (parfois appelé programme de promotion ou de sensibilisation à la sécurité), afin de leur enseigner tout ce que vous souhaiteriez qu'ils sachent. Cela les tiendra à jour, les aidera à travailler de manière sécurisée et rendra la culture de la sécurité plus positive sur leur lieu de travail. Cela améliore souvent aussi la confiance entre les équipes et favorise de meilleures relations de travail. L'OWASP vous accompagne avec le [Guide OWASP des référents sécurité](https://securitychampions.owasp.org/), qui est enrichi progressivement.

* Le projet OWASP Education fournit des supports de formation pour aider à former les développeurs à la sécurité des applications web. Pour apprendre concrètement à propos des vulnérabilités, essayez le [projet OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) ou [OWASP WebGoat](https://owasp.org/www-project-webgoat/). Pour rester à jour, participez à une [conférence OWASP AppSec](https://owasp.org/events/), à une [formation lors d'une conférence OWASP](https://owasp.org/events/) ou aux réunions d'un [chapitre OWASP](https://owasp.org/chapters/) local.

### 5. Donner de la visibilité à la direction

* Pilotez avec des indicateurs. Orientez les décisions d'amélioration et de financement à partir des indicateurs et des données d'analyse recueillis. Les indicateurs comprennent notamment le respect des pratiques et activités de sécurité, les vulnérabilités introduites, les vulnérabilités corrigées, la couverture de l'application et la densité des défauts par type et par nombre d'occurrences.

* Analysez les données issues des activités de mise en œuvre et de vérification afin de rechercher les causes racines et les modèles de vulnérabilités, et de conduire des améliorations stratégiques et systémiques dans toute l'entreprise. Tirez les leçons des erreurs et proposez des incitations positives pour encourager les améliorations.

## Établir et utiliser des processus de sécurité reproductibles et des contrôles de sécurité standard

### Phase des exigences et de la gestion des ressources

* Recueillez et négociez avec le métier les exigences métier d'une application, notamment les exigences de protection relatives à la confidentialité, à l'authenticité, à l'intégrité et à la disponibilité de tous les actifs de données, ainsi que la logique métier attendue.

* Rassemblez les exigences techniques, y compris les exigences de sécurité fonctionnelles et non fonctionnelles. L'OWASP recommande d'utiliser [l'OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/) comme guide pour définir les exigences de sécurité de vos applications.

* Planifiez et négociez le budget couvrant tous les aspects de la conception, de la construction, des tests et de l'exploitation, y compris les activités de sécurité.

* Ajoutez les activités de sécurité au calendrier du projet.

* Présentez-vous comme le représentant de la sécurité lors du lancement du projet afin que chacun sache à qui s'adresser.

### Appel d'offres (RFP) et contractualisation

* Négociez les exigences avec les développeurs internes ou externes, notamment les recommandations et exigences de sécurité relatives à votre programme de sécurité, par exemple le SDLC et les bonnes pratiques.

* Évaluez le respect de toutes les exigences techniques, y compris celles de la phase de planification et de conception.

* Négociez toutes les exigences techniques, notamment la conception, la sécurité et les accords de niveau de service (SLA).

* Adoptez des modèles et des listes de contrôle, tels que [l'annexe OWASP sur les contrats de logiciels sécurisés](https://owasp.org/www-community/OWASP_Secure_Software_Contract_Annex).<br>**Remarque :** *Cette annexe est prévue pour le droit des contrats américain ; consultez un professionnel du droit qualifié avant d'utiliser le modèle d'annexe.*

### Phase de planification et de conception

* Négociez la planification et la conception avec les développeurs et les parties prenantes internes, par exemple les spécialistes de la sécurité.

* Définissez l'architecture de sécurité, les contrôles, les contre-mesures et les revues de conception adaptés aux besoins de protection et au niveau de menace attendu. Ces éléments doivent être accompagnés par des spécialistes de la sécurité.

* Plutôt que d'ajouter la sécurité après coup à vos applications et API, il est beaucoup plus économique de l'intégrer dès le départ. L'OWASP recommande les [aide-mémoire OWASP](https://cheatsheetseries.owasp.org/index.html) et les [contrôles proactifs OWASP](https://top10proactive.owasp.org/) comme points de départ pour concevoir une sécurité intégrée dès le début.

* Réalisez une modélisation des menaces ; consultez l'[aide-mémoire OWASP sur la modélisation des menaces](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).

* Enseignez aux architectes logiciels les concepts et modèles de conception sécurisés et demandez-leur de les intégrer à leurs conceptions lorsque cela est possible.

* Examinez les flux de données avec vos développeurs.

* Ajoutez des récits utilisateurs de sécurité à côté de tous vos autres récits utilisateurs.

### Cycle de vie du développement sécurisé

* Pour améliorer le processus suivi par votre organisation lors de la construction d'applications et d'API, l'OWASP recommande le [Software Assurance Maturity Model (SAMM)](https://owasp.org/www-project-samm/). Ce modèle aide les organisations à élaborer et à mettre en œuvre une stratégie de sécurité logicielle adaptée aux risques particuliers auxquels elles sont confrontées.

* Formez vos développeurs logiciels aux pratiques de développement sécurisé et à toute autre compétence qui peut les aider à créer des applications plus robustes et plus sécurisées.

* Effectuez des revues de code ; consultez l'[aide-mémoire OWASP sur la revue de code sécurisé](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html).

* Fournissez à vos développeurs des outils de sécurité, puis apprenez-leur à les utiliser, notamment les outils d'analyse statique, d'analyse de composition logicielle, d'analyse des secrets et les scanners d'[Infrastructure as Code (IaC)](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html).

* Créez si possible des garde-fous pour vos développeurs (des protections techniques qui les orientent vers des choix plus sûrs).

* Construire des contrôles de sécurité solides et utilisables est difficile. Proposez autant que possible des valeurs sécurisées par défaut et créez des « chemins pavés » : la façon la plus simple de faire quelque chose doit aussi être la plus sûre et constituer naturellement la voie privilégiée. Les [aide-mémoire OWASP](https://cheatsheetseries.owasp.org/index.html) sont un bon point de départ pour les développeurs, et de nombreux frameworks modernes proposent désormais des contrôles de sécurité standard et efficaces pour l'autorisation, la validation, la prévention des CSRF, etc.

* Fournissez à vos développeurs des extensions d'IDE liées à la sécurité et encouragez-les à les utiliser.

* Fournissez-leur un outil de gestion des secrets, les licences nécessaires et la documentation expliquant comment l'utiliser.

* Fournissez-leur une IA privée, idéalement configurée avec un serveur RAG rempli de documentation de sécurité utile, des prompts rédigés par votre équipe pour obtenir de meilleurs résultats et un serveur MCP qui appelle les outils de sécurité choisis par votre organisation. Apprenez-leur à utiliser l'IA en toute sécurité : ils le feront que cela vous plaise ou non.

### Mettre en place des tests continus de sécurité des applications

* Testez les fonctions techniques et l'intégration à l'architecture informatique, et coordonnez les tests métier.

* Créez des cas de test « d'utilisation » et « d'abus » du point de vue technique et métier.

* Gérez les tests de sécurité selon les processus internes, les besoins de protection et le niveau de menace supposé de l'application.

* Fournissez des outils de test de sécurité (fuzzers, DAST, etc.), un environnement de test sûr et une formation à leur utilisation, OU réalisez les tests vous-même, OU engagez un testeur.

* Si vous avez besoin d'un niveau d'assurance élevé, envisagez un test d'intrusion formel ainsi que des tests de résistance et de performance.

* Travaillez avec vos développeurs pour les aider à décider ce qu'ils doivent corriger dans les rapports de bugs et assurez-vous que leurs responsables leur accordent le temps nécessaire.

### Déploiement

* Mettez l'application en production et migrez depuis les applications précédemment utilisées si nécessaire.

* Finalisez toute la documentation, notamment la base de données de gestion des changements (CMDB) et l'architecture de sécurité.

### Exploitation et gestion des changements

* L'exploitation doit inclure des recommandations pour la gestion de la sécurité de l'application, par exemple la gestion des correctifs.

* Sensibilisez les utilisateurs à la sécurité et gérez les conflits entre utilisabilité et sécurité.

* Planifiez et gérez les changements, par exemple la migration vers de nouvelles versions de l'application ou d'autres composants tels que le système d'exploitation, les intergiciels et les bibliothèques.

* Assurez-vous que toutes les applications figurent dans votre inventaire et que toutes les informations importantes sont documentées. Mettez à jour toute la documentation, notamment la CMDB, l'architecture de sécurité, les contrôles et les contre-mesures, ainsi que les procédures opérationnelles ou la documentation de projet.

* Mettez en place la journalisation, la surveillance et les alertes pour toutes les applications. Ajoutez-les lorsqu'elles sont absentes.

* Créez des processus de mise à jour et d'application des correctifs efficaces.

* Créez des calendriers d'analyse réguliers (si possible analyse dynamique, statique, des secrets, de l'IaC et de la composition logicielle).

* Définissez des SLA pour corriger les bugs de sécurité.

* Fournissez un moyen aux employés (et idéalement aussi à vos clients) de signaler les bugs.

* Mettez en place une équipe de réponse aux incidents formée, qui comprend à quoi ressemblent les attaques logicielles et qui sait utiliser les outils d'observabilité.

* Exécutez des outils de blocage ou de protection pour arrêter les attaques automatisées.

* Renforcez les configurations une fois par an, ou plus souvent.

* Effectuez au moins un test d'intrusion annuel, selon le niveau d'assurance requis pour votre application.

* Mettez en place des processus et des outils pour renforcer et protéger votre chaîne d'approvisionnement logicielle.

* Établissez et mettez à jour un plan de continuité d'activité et de reprise après sinistre qui inclut vos applications les plus importantes et les outils utilisés pour les maintenir.

### Mise hors service des systèmes

* Les données nécessaires doivent être archivées. Toutes les autres données doivent être effacées de manière sécurisée.

* Mettez l'application hors service de manière sécurisée, notamment en supprimant les comptes, rôles et permissions inutilisés.

* Indiquez l'état « retirée » de l'application dans la CMDB.

## Utiliser le Top 10 de l'OWASP comme norme

Le Top 10 de l'OWASP est avant tout un document de sensibilisation. Cela n'a toutefois pas empêché les organisations de l'utiliser comme norme de fait de l'industrie AppSec depuis sa création en 2003. Si vous souhaitez utiliser le Top 10 de l'OWASP comme norme de codage ou de test, sachez qu'il s'agit du strict minimum et seulement d'un point de départ.

L'une des difficultés liées à l'utilisation du Top 10 de l'OWASP comme norme est que nous documentons des risques AppSec et non nécessairement des problèmes faciles à tester. Par exemple, [A06:2025 - Conception non sécurisée](A06_2025-Insecure_Design.md) dépasse le périmètre de la plupart des formes de test. Un autre exemple est la vérification de la mise en place d'une journalisation et d'une surveillance présentes, utilisées et efficaces ; elle ne peut être réalisée qu'au moyen d'entretiens et de l'examen d'un échantillon de réponses efficaces aux incidents. Un outil d'analyse statique du code peut rechercher l'absence de journalisation, mais il peut être impossible de déterminer si la logique métier ou le contrôle d'accès journalise les violations de sécurité critiques. Les testeurs d'intrusion peuvent seulement constater qu'ils ont déclenché une réponse aux incidents dans un environnement de test, qui est rarement surveillé de la même manière que la production.

Voici nos recommandations sur les cas où il est approprié d'utiliser le Top 10 de l'OWASP :

<table>
  <tr>
   <td><strong>Cas d'utilisation</strong>
   </td>
   <td><strong>Top 10 de l'OWASP 2025</strong>
   </td>
   <td><strong>OWASP Application Security Verification Standard</strong>
   </td>
  </tr>
  <tr>
   <td>Sensibilisation
   </td>
   <td>Oui
   </td>
   <td>
   </td>
  </tr>
  <tr>
   <td>Formation
   </td>
   <td>Niveau débutant
   </td>
   <td>Complète
   </td>
  </tr>
  <tr>
   <td>Conception et architecture
   </td>
   <td>Occasionnellement
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Norme de codage
   </td>
   <td>Strict minimum
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Revue de code sécurisé
   </td>
   <td>Strict minimum
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Liste de contrôle de revue par les pairs
   </td>
   <td>Strict minimum
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Tests unitaires
   </td>
   <td>Occasionnellement
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Tests d'intégration
   </td>
   <td>Occasionnellement
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Tests d'intrusion
   </td>
   <td>Strict minimum
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Prise en charge par les outils
   </td>
   <td>Strict minimum
   </td>
   <td>Oui
   </td>
  </tr>
  <tr>
   <td>Chaîne d'approvisionnement sécurisée
   </td>
   <td>Occasionnellement
   </td>
   <td>Oui
   </td>
  </tr>
</table>

Nous encourageons toute personne souhaitant adopter une norme de sécurité des applications à utiliser [l'OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) (ASVS), qui est conçu pour être vérifiable et testable et peut être utilisé à toutes les étapes d'un cycle de développement sécurisé.

L'ASVS est le seul choix acceptable pour les éditeurs d'outils. En raison de la nature de plusieurs risques du Top 10 de l'OWASP, les outils ne peuvent pas détecter, tester ou protéger de manière exhaustive contre le Top 10, notamment [A06:2025 - Conception non sécurisée](A06_2025-Insecure_Design.md). L'OWASP déconseille toute affirmation de couverture complète du Top 10, car elle serait tout simplement fausse.
