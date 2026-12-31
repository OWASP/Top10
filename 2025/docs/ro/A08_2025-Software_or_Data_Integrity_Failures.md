# A08:2025 Probleme de integritate a software-ului sau a datelor ![](../assets/TOP_10_Icons_Final_Software_and_Data_Integrity_Failures.png){: style="height:80px;width:80px" align="right"}

## Context

Categoria rămâne pe locul 8. Am înlocuit „și” cu „sau” în denumire ca să fie clar că problema poate afecta fie programele, fie datele. Aici analizăm ce se întâmplă când codul sau datele trec dintr-o zonă în alta, cu niveluri diferite de încredere. Spre deosebire de analiza întregului lanț de aprovizionare, aici verificăm fiecare element în parte. De exemplu, cum știm că o actualizare sau un fișier important a rămas intact?

Exemplele includ preluarea de funcții dintr-un mediu controlat de o sursă nesigură (CWE-829), modificarea fără control suficient a atributelor stabilite dinamic pentru un obiect (CWE-915) și deserializarea datelor din surse nesigure (CWE-502).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>14</td></tr>
  <tr><td>Incidență maximă</td><td>8,98%</td></tr>
  <tr><td>Incidență medie</td><td>2,75%</td></tr>
  <tr><td>Acoperire maximă</td><td>78,52%</td></tr>
  <tr><td>Acoperire medie</td><td>45,49%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,11</td></tr>
  <tr><td>Impact mediu ponderat</td><td>4,79</td></tr>
  <tr><td>Total cazuri</td><td>501.327</td></tr>
  <tr><td>Total CVE</td><td>3.331</td></tr>
</table>

## Descriere

O problemă de integritate apare când aplicația sau infrastructura acceptă cod ori date fără să verifice dacă sunt valide și provin dintr-o sursă de încredere.

De exemplu, aplicația poate folosi extensii, biblioteci sau module din depozite ori rețele de distribuție a conținutului (CDN) nesigure. Un sistem de integrare și livrare continuă (CI/CD) care nu verifică ce primește și ce livrează poate introduce cod vulnerabil sau rău intenționat. Urmările pot include accesul neautorizat sau compromiterea sistemului. Riscul apare și când sistemul preia cod sau pachete din locuri nesigure ori le folosește fără să le verifice semnătura sau integritatea prin altă metodă.

Multe aplicații descarcă și instalează automat actualizări. Dacă verificările sunt insuficiente, o actualizare falsă poate ajunge să ruleze pe toate dispozitivele care folosesc aplicația.

O altă problemă apare când aplicația transformă un obiect într-un șir de date pentru a-l păstra sau transmite. Aceasta se numește *serializare*. Dacă cineva poate modifica datele, refacerea obiectului din ele, adică *deserializarea*, poate fi periculoasă.

## Cum poți preveni problema

* Folosește semnături digitale sau metode similare ca să verifici dacă programele și datele provin din sursa așteptată și au rămas intacte.
* Configurează instrumentele de gestionare a dependențelor, precum npm și Maven, să folosească doar depozite de încredere. Dacă riscul este mare, ia în calcul un depozit intern cu pachete verificate.
* Cere verificarea modificărilor de cod și de configurare înainte de integrare. Astfel reduci șansa ca cineva să introducă modificări rău intenționate în procesul de livrare.
* Separă etapele procesului CI/CD, configurează-le atent și controlează accesul pentru a proteja codul de la compilare până la instalare.
* Când primești date serializate de la clienți în care nu poți avea încredere, mai ales dacă datele sunt nesemnate sau necriptate, verifică integritatea lor înainte de folosire. Verifică semnătura digitală și ia măsuri pentru a detecta atât modificările, cât și retrimiterea unor mesaje vechi.

## Exemple de atacuri

**Exemplul 1. O funcție web oferită de un terț.** O companie folosește un furnizor extern de asistență. Printr-o înregistrare DNS, serviciul `myCompany.SupportProvider.com` devine accesibil la `support.myCompany.com`. Browserul trimite furnizorului și cookie-urile valabile pentru întregul domeniu `myCompany.com`, inclusiv pe cele de autentificare. Cine are acces la infrastructura furnizorului poate fura aceste cookie-uri și prelua sesiunile utilizatorilor care au vizitat pagina de asistență.

**Exemplul 2. Actualizări fără semnătură.** Multe routere de acasă, decodoare TV și alte dispozitive nu verifică semnătura actualizărilor programului intern (firmware). Aceste programe nesemnate sunt tot mai des vizate de atacuri. Uneori, producătorul poate corecta problema doar într-o versiune viitoare, iar dispozitivele vechi rămân expuse până la scoaterea din uz.

**Exemplul 3. Un pachet dintr-o sursă nesigură.** Un dezvoltator nu găsește versiunea nouă a unui pachet prin instrumentul obișnuit de încredere. O descarcă de pe un site oarecare. Pachetul nu are semnătură care să îi confirme integritatea și conține cod rău intenționat.

**Exemplul 4. Deserializare nesigură.** O aplicație React apelează microservicii Spring Boot. Pentru a evita modificarea directă a stării utilizatorului, echipa o serializează și o trimite între client și server la fiecare cerere. Un atacator recunoaște după prefixul „rO0” formatul unui obiect Java codificat în Base64 și exploatează deserializarea nesigură cu [Java Deserialization Scanner](https://github.com/federicodotta/Java-Deserialization-Scanner). Ajunge astfel să ruleze cod de la distanță pe serverul aplicației.

## Referințe

* [OWASP Cheat Sheet: Software Supply Chain Security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html)
* [OWASP Cheat Sheet: Infrastructure as Code](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html)
* [OWASP Cheat Sheet: Deserialization](https://wiki.owasp.org/index.php/Deserialization_Cheat_Sheet)
* [SAFECode Software Integrity Controls](https://safecode.org/publication/SAFECode_Software_Integrity_Controls0610.pdf)
* [A 'Worst Nightmare' Cyberattack: The Untold Story Of The SolarWinds Hack](https://www.npr.org/2021/04/16/985439655/a-worst-nightmare-cyberattack-the-untold-story-of-the-solarwinds-hack)
* [CodeCov Bash Uploader Compromise](https://about.codecov.io/security-update)
* [Securing DevOps by Julien Vehent](https://www.manning.com/books/securing-devops)
* [Insecure Deserialization by Tenendo](https://tenendo.com/insecure-deserialization/)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-345 – Verificarea insuficientă a autenticității datelor](https://cwe.mitre.org/data/definitions/345.html)
* [CWE-353 – Lipsa unui mecanism de verificare a integrității](https://cwe.mitre.org/data/definitions/353.html)
* [CWE-426 – Cale de căutare nesigură](https://cwe.mitre.org/data/definitions/426.html)
* [CWE-427 – Element necontrolat în calea de căutare](https://cwe.mitre.org/data/definitions/427.html)
* [CWE-494 – Descărcarea codului fără verificarea integrității](https://cwe.mitre.org/data/definitions/494.html)
* [CWE-502 – Deserializarea datelor din surse nesigure](https://cwe.mitre.org/data/definitions/502.html)
* [CWE-506 – Cod rău intenționat încorporat în program](https://cwe.mitre.org/data/definitions/506.html)
* [CWE-509 – Cod rău intenționat care se multiplică singur (virus sau vierme)](https://cwe.mitre.org/data/definitions/509.html)
* [CWE-565 – Încredere în cookie-uri fără validare și verificarea integrității](https://cwe.mitre.org/data/definitions/565.html)
* [CWE-784 – Decizie de securitate bazată pe cookie-uri neverificate](https://cwe.mitre.org/data/definitions/784.html)
* [CWE-829 – Includerea unei funcții dintr-un mediu nesigur](https://cwe.mitre.org/data/definitions/829.html)
* [CWE-830 – Includerea unei funcții web dintr-o sursă nesigură](https://cwe.mitre.org/data/definitions/830.html)
* [CWE-915 – Control insuficient asupra modificării atributelor stabilite dinamic pentru un obiect](https://cwe.mitre.org/data/definitions/915.html)
* [CWE-926 – Expunerea incorectă a componentelor unei aplicații Android](https://cwe.mitre.org/data/definitions/926.html)
