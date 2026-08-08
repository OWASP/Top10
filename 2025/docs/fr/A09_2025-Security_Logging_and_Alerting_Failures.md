# A09:2025 Défaillances de la journalisation et des alertes de sécurité ![icône](../assets/TOP_10_Icons_Final_Security_Logging_and_Monitoring_Failures.png){: style="height:80px;width:80px" align="right"}

## Contexte

Les défaillances de la journalisation et des alertes de sécurité conservent leur 9e place. Cette catégorie change légèrement de nom afin de mettre l'accent sur la fonction d'alerte nécessaire pour déclencher une action à partir des événements de journalisation pertinents. Elle sera toujours sous-représentée dans les données et a de nouveau été élue par les participants à l'enquête communautaire pour figurer dans la liste. Cette catégorie est extrêmement difficile à tester et est peu représentée dans les données CVE/CVSS (seulement 723 CVE), mais elle peut avoir un impact considérable sur la visibilité, l'alerte et l'analyse forensique des incidents. Elle inclut notamment les problèmes de *gestion correcte de l'encodage de sortie dans les fichiers journaux (CWE-117), d'insertion de données sensibles dans les fichiers journaux (CWE-532) et de journalisation insuffisante (CWE-778)*.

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
   <td>5
   </td>
   <td>11.33%
   </td>
   <td>3.91%
   </td>
   <td>85.96%
   </td>
   <td>46.48%
   </td>
   <td>7.19
   </td>
   <td>2.65
   </td>
   <td>260,288
   </td>
   <td>723
   </td>
  </tr>
</table>

## Description

Sans journalisation ni surveillance, les attaques et les compromissions ne peuvent pas être détectées ; sans alertes, il est très difficile de réagir rapidement et efficacement lors d'un incident de sécurité. Une journalisation, une surveillance continue, une détection ou des alertes insuffisantes pour déclencher des réponses actives peuvent se manifester lorsque :

* les événements auditables, tels que les connexions, les échecs de connexion et les transactions de grande valeur, ne sont pas journalisés ou le sont de manière incohérente (par exemple, seuls les succès de connexion sont journalisés, et non les tentatives échouées) ;
* les avertissements et les erreurs ne produisent aucun message de journalisation, ou produisent des messages insuffisants ou peu clairs ;
* l'intégrité des journaux n'est pas correctement protégée contre les altérations ;
* les journaux des applications et des API ne sont pas surveillés pour détecter les activités suspectes ;
* les journaux sont stockés uniquement en local et ne sont pas correctement sauvegardés ;
* les seuils d'alerte appropriés et les processus d'escalade des réponses ne sont pas en place ou ne sont pas efficaces. Les alertes ne sont pas reçues ou examinées dans un délai raisonnable ;
* les tests d'intrusion et les analyses réalisées par des outils de test de sécurité applicative dynamiques (DAST), tels que Burp ou ZAP, ne déclenchent pas d'alertes ;
* l'application ne peut pas détecter, faire remonter ou signaler les attaques actives en temps réel ou quasi temps réel ;
* vous êtes exposé à une fuite d'informations sensibles en rendant les événements de journalisation et d'alerte visibles à un utilisateur ou à un attaquant (voir [A01:2025 - Contrôles d'accès défaillants](A01_2025-Broken_Access_Control.md)), ou en journalisant des informations sensibles qui ne devraient pas l'être (telles que des données personnelles ou de santé) ;
* vous êtes exposé à des injections ou attaques contre les systèmes de journalisation ou de surveillance si les données de journalisation ne sont pas correctement encodées ;
* l'application ne détecte pas ou gère mal les erreurs et autres conditions exceptionnelles, de sorte que le système ignore qu'une erreur s'est produite et ne peut donc pas journaliser le problème ;
* des cas d'utilisation adéquats pour l'émission d'alertes font défaut ou sont obsolètes et ne permettent pas de reconnaître une situation particulière ;
* trop de faux positifs rendent impossible la distinction entre les alertes importantes et les alertes secondaires. Elles sont alors reconnues trop tard, voire pas du tout, en raison de la surcharge de l'équipe du SOC ;
* les alertes détectées ne peuvent pas être traitées correctement parce que le guide opératoire correspondant au cas d'utilisation est incomplet, obsolète ou absent.

## Comment s'en prémunir

Les développeurs doivent implémenter tout ou partie des contrôles suivants, selon le risque de l'application :

* s'assurer que tous les échecs de connexion, de contrôle d'accès et de validation des entrées côté serveur peuvent être journalisés avec suffisamment de contexte utilisateur pour identifier les comptes suspects ou malveillants et être conservés assez longtemps pour permettre une analyse forensique différée ;
* s'assurer que chaque partie de l'application contenant un contrôle de sécurité est journalisée, que le contrôle réussisse ou échoue ;
* s'assurer que les journaux sont générés dans un format facilement exploitable par les solutions de gestion des journaux ;
* s'assurer que les données de journalisation sont correctement encodées afin de prévenir les injections ou attaques contre les systèmes de journalisation et de surveillance ;
* s'assurer que toutes les transactions disposent d'une piste d'audit assortie de contrôles d'intégrité empêchant l'altération ou la suppression, par exemple au moyen de tables de base de données en ajout seulement ou d'un mécanisme équivalent ;
* s'assurer que toutes les transactions qui déclenchent une erreur sont annulées puis recommencées. Toujours échouer de manière sécurisée, en refusant par défaut ;
* si votre application ou ses utilisateurs ont un comportement suspect, émettre une alerte. Créer des recommandations pour vos développeurs afin qu'ils puissent programmer ce comportement, ou acheter un système qui le gère ;
* les équipes DevSecOps et de sécurité doivent établir des cas d'utilisation efficaces de surveillance et d'alerte, accompagnés de guides opératoires, afin que les activités suspectes soient détectées et traitées rapidement par l'équipe du centre des opérations de sécurité (SOC) ;
* ajouter des « honeytokens » comme pièges pour les attaquants dans votre application, par exemple dans la base de données, les données ou sous la forme d'une identité utilisateur réelle ou technique. Comme ils ne sont pas utilisés dans le fonctionnement normal, tout accès génère des données de journalisation qui peuvent déclencher une alerte avec presque aucun faux positif ;
* l'analyse comportementale et l'IA peuvent constituer une technique supplémentaire facultative pour maintenir un faible taux de faux positifs dans les alertes ;
* établir ou adopter un plan de réponse aux incidents et de reprise, tel que le NIST 800-61r2 ou une version ultérieure. Former les développeurs logiciels à reconnaître les attaques et incidents applicatifs afin qu'ils puissent les signaler.

Il existe des produits commerciaux et open source de protection des applications, tels que l'OWASP ModSecurity Core Rule Set, ainsi que des logiciels open source de corrélation des journaux, comme la pile Elasticsearch, Logstash et Kibana (ELK), qui proposent des tableaux de bord personnalisés et des alertes susceptibles de vous aider à lutter contre ces problèmes. Il existe également des outils commerciaux d'observabilité qui peuvent vous aider à réagir ou à bloquer les attaques presque en temps réel.

## Exemples de scénarios d'attaque

**Scénario n° 1 :** l'exploitant du site web d'un organisme d'assurance santé pour enfants n'a pas pu détecter une compromission en raison de l'absence de surveillance et de journalisation. Un tiers a informé l'organisme qu'un attaquant avait accédé à des milliers de dossiers médicaux sensibles concernant plus de 3,5 millions d'enfants et les avait modifiés. L'analyse post-incident a révélé que les développeurs du site web n'avaient pas corrigé d'importantes vulnérabilités. Le système n'étant ni journalisé ni surveillé, la violation de données pouvait être en cours depuis 2013, soit pendant plus de sept ans.

**Scénario n° 2 :** une grande compagnie aérienne indienne a subi une violation de données portant sur plus de dix ans de données personnelles de millions de passagers, notamment des données de passeport et de cartes bancaires. La violation s'est produite chez un fournisseur tiers d'hébergement cloud, qui a informé la compagnie aérienne de l'incident après un certain temps.

**Scénario n° 3 :** une grande compagnie aérienne européenne a subi une violation de données à déclarer au titre du RGPD. La violation aurait été causée par des vulnérabilités de sécurité d'une application de paiement exploitées par des attaquants, qui ont collecté plus de 400 000 enregistrements de paiements clients. L'autorité de protection de la vie privée a infligé une amende de 20 millions de livres à la compagnie aérienne.

## Références

* [Contrôles proactifs OWASP : C9 : implémenter la journalisation et la surveillance](https://top10proactive.owasp.org/archive/2024/the-top-10/c9-security-logging-and-monitoring/)
* [OWASP Application Security Verification Standard : V16 Journalisation de sécurité et gestion des erreurs](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
* [Aide-mémoire OWASP : vocabulaire de la journalisation applicative](https://cheatsheetseries.owasp.org/cheatsheets/Application_Logging_Vocabulary_Cheat_Sheet.html)
* [Aide-mémoire OWASP : journalisation](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
* [Intégrité des données : reprise après un rançongiciel et autres événements destructeurs](https://csrc.nist.gov/publications/detail/sp/1800-11/final)
* [Intégrité des données : identifier et protéger les actifs contre les rançongiciels et autres événements destructeurs](https://csrc.nist.gov/publications/detail/sp/1800-25/final)
* [Intégrité des données : détecter les rançongiciels et autres événements destructeurs et y répondre](https://csrc.nist.gov/publications/detail/sp/1800-26/final)
* [Exemple concret de telles défaillances lors de la compromission de Snowflake](https://www.huntress.com/threat-library/data-breach/snowflake-data-breach)

## Liste des CWE associées

* [CWE-117 Neutralisation incorrecte de la sortie pour les journaux](https://cwe.mitre.org/data/definitions/117.html)
* [CWE-221 Perte d'informations par omission](https://cwe.mitre.org/data/definitions/221.html)
* [CWE-223 Omission d'informations pertinentes pour la sécurité](https://cwe.mitre.org/data/definitions/223.html)
* [CWE-532 Insertion d'informations sensibles dans un fichier journal](https://cwe.mitre.org/data/definitions/532.html)
* [CWE-778 Journalisation insuffisante](https://cwe.mitre.org/data/definitions/778.html)
