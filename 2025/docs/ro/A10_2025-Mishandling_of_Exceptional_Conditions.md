# A10:2025 Tratarea greșită a situațiilor excepționale ![](../assets/TOP_10_Icons_Final_Mishandling_of_Exceptional_Conditions.png){: style="height:80px;width:80px" align="right"}

## Context

Această categorie este nouă în 2025. Cuprinde 24 de tipuri de slăbiciuni legate de tratarea erorilor, greșeli de logică, permiterea accesului după o eroare și alte reacții incorecte la situații neobișnuite. Unele erau atribuite înainte calității slabe a codului. O categorie mai precisă ne ajută să oferim sfaturi mai utile.

Exemplele includ mesaje de eroare care dezvăluie informații sensibile (CWE-209), lipsa unei reacții adecvate când lipsește un parametru (CWE-234) sau când drepturile sunt insuficiente (CWE-274), accesarea memoriei printr-un pointer nul (CWE-476) și permiterea unei operațiuni după ce verificarea a eșuat (CWE-636, „fail open”).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>24</td></tr>
  <tr><td>Incidență maximă</td><td>20,67%</td></tr>
  <tr><td>Incidență medie</td><td>2,95%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>37,95%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,11</td></tr>
  <tr><td>Impact mediu ponderat</td><td>3,81</td></tr>
  <tr><td>Total cazuri</td><td>769.581</td></tr>
  <tr><td>Total CVE</td><td>3.416</td></tr>
</table>

## Descriere

Ce face aplicația dacă rămâne fără memorie, pierde conexiunea la rețea sau nu are drepturile necesare? Problemele apar când aplicația nu previne o situație neobișnuită, nu o detectează la timp sau nu reacționează corect. Se poate opri brusc, se poate comporta imprevizibil ori poate deveni vulnerabilă.

Uneori aplicația nu verifică datele primite sau le verifică doar parțial. Alteori tratează erorile prea târziu, departe de funcția în care au apărut. Dacă tratează excepțiile diferit de la un loc la altul sau le ignoră, sistemul poate ajunge într-o stare în care următorul pas nu mai este clar. Erorile greu de observat pot pune mult timp în pericol întreaga aplicație.

Printre consecințe se numără erorile de logică, depășirea limitelor de memorie și tranzacțiile frauduloase. Rezultatul poate depinde de ordinea în care se execută două operațiuni simultane. Pot apărea probleme cu starea aplicației, resursele, sincronizarea, autentificarea sau autorizarea. Cineva poate provoca intenționat erori pentru a afecta confidențialitatea, integritatea ori disponibilitatea sistemului sau a datelor.

## Cum poți preveni problema

**Planifică din timp ce se întâmplă la fiecare eroare.** Detectează problema cât mai aproape de locul în care apare. Ia măsuri concrete pentru a o rezolva și a readuce sistemul într-o stare sigură. Arată utilizatorului un mesaj ușor de înțeles, înregistrează evenimentul și trimite o alertă dacă este cazul.

Adaugă un mecanism global pentru excepțiile care scapă verificărilor locale. Urmărește erorile repetate și tiparele care pot semnala un atac în curs. Dacă poți, declanșează automat o reacție de protecție sau blochează activitatea suspectă. Astfel poți opri și programele automate care încearcă să profite de erori.

**La o eroare, oprește operațiunea în siguranță.** Nu lăsa infrastructura să decidă ce urmează. Dacă o tranzacție s-a oprit la jumătate, anulează toți pașii deja efectuați și reia tranzacția de la început. Continuarea de la un pas intermediar poate produce greșeli imposibil de reparat.

**Stabilește limite.** Limitează frecvența cererilor și resursele disponibile. Încetinește prelucrarea când este necesar. Consumul nelimitat poate face aplicația indisponibilă, poate permite încercări repetate de ghicire a parolelor și poate genera facturi uriașe pentru servicii în cloud.

Dacă aceeași eroare apare foarte des, poți păstra mesajul inițial și adăuga numărul de repetări și intervalul în care s-au produs. Păstrează formatul de care depind sistemele automate de jurnalizare și monitorizare. Vezi [A09:2025 – Probleme cu jurnalele și alertele de securitate](A09_2025-Security_Logging_and_Alerting_Failures.md).

**Folosește aceeași procedură în toată aplicația.** Validează strict datele primite. Dacă trebuie să accepți caractere potențial periculoase, curăță datele sau tratează caracterele conform regulilor contextului. Centralizează tratarea erorilor, jurnalizarea, monitorizarea și alertele. Folosește un mecanism comun pentru excepții, ca să eviți reacțiile diferite la aceeași problemă.

Include aceste măsuri în cerințele de securitate ale proiectului. La proiectare, analizează amenințările și verifică soluția din perspectiva securității. Examinează codul sau folosește analiza statică. Testează performanța sistemului final și comportamentul lui la sarcină extremă și fă teste de penetrare.

Pe cât posibil, folosește aceeași metodă în toată organizația. Le va fi mai ușor celor care verifică sau auditează codul să observe erorile.

## Exemple de atacuri

**Exemplul 1. Epuizarea resurselor.** Aplicația detectează excepțiile apărute la încărcarea fișierelor, dar nu eliberează resursele folosite. După fiecare eroare, alte resurse rămân blocate. În cele din urmă, serviciul devine indisponibil.

**Exemplul 2. Divulgarea datelor sensibile.** Aplicația arată utilizatorului întregul mesaj de eroare al bazei de date. Provocând erori repetate, un atacator poate afla detalii interne care îl ajută să pregătească un atac prin injecție SQL.

**Exemplul 3. O tranzacție financiară întreruptă.** Aplicația scade suma din contul plătitorului, o adaugă în contul destinatarului și apoi înregistrează tranzacția. Un atacator întrerupe conexiunea între pași. Dacă sistemul nu anulează întreaga operațiune, contul plătitorului se poate goli. Dacă operațiunile se suprapun într-o anumită ordine, destinatarul poate primi suma de mai multe ori.

## Referințe

OWASP MASVS‑RESILIENCE

- [OWASP Cheat Sheet: Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

- [OWASP Cheat Sheet: Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)

- [OWASP Application Security Verification Standard (ASVS): V16.5 Error Handling](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling)

- [OWASP Testing Guide: 4.8.1 Testing for Error Handling](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling)

* [Best practices for exceptions (Microsoft, .Net)](https://learn.microsoft.com/en-us/dotnet/standard/exceptions/best-practices-for-exceptions)

* [Clean Code and the Art of Exception Handling (Toptal)](https://www.toptal.com/developers/abap/clean-code-and-the-art-of-exception-handling)

* [General error handling rules (Google for Developers)](https://developers.google.com/tech-writing/error-messages/error-handling)

* [Example of real-world mishandling of an exceptional condition](https://www.firstreference.com/blog/human-error-and-internal-control-failures-cause-us62m-fine/)

## Tipuri de slăbiciuni asociate (CWE)
* [CWE-209 – Mesaj de eroare care conține informații sensibile](https://cwe.mitre.org/data/definitions/209.html)
* [CWE-215 – Informații sensibile incluse în codul de depanare](https://cwe.mitre.org/data/definitions/215.html)
* [CWE-234 – Tratarea incorectă a unui parametru lipsă](https://cwe.mitre.org/data/definitions/234.html)
* [CWE-235 – Tratarea incorectă a parametrilor suplimentari](https://cwe.mitre.org/data/definitions/235.html)
* [CWE-248 – Excepție netratată](https://cwe.mitre.org/data/definitions/248.html)
* [CWE-252 – Valoare returnată fără a fi verificată](https://cwe.mitre.org/data/definitions/252.html)
* [CWE-274 – Tratarea incorectă a drepturilor insuficiente](https://cwe.mitre.org/data/definitions/274.html)
* [CWE-280 – Tratarea incorectă a permisiunilor sau drepturilor insuficiente](https://cwe.mitre.org/data/definitions/280.html)
* [CWE-369 – Împărțire la zero](https://cwe.mitre.org/data/definitions/369.html)
* [CWE-390 – Detectarea unei erori fără a lua măsuri](https://cwe.mitre.org/data/definitions/390.html)
* [CWE-391 – Condiție de eroare neverificată](https://cwe.mitre.org/data/definitions/391.html)
* [CWE-394 – Cod de stare sau valoare returnată neașteptată](https://cwe.mitre.org/data/definitions/394.html)
* [CWE-396 – Folosirea unei clauze catch pentru o excepție generică](https://cwe.mitre.org/data/definitions/396.html)
* [CWE-397 – Declararea unei excepții generice prin throws](https://cwe.mitre.org/data/definitions/397.html)
* [CWE-460 – Curățare incorectă după declanșarea unei excepții](https://cwe.mitre.org/data/definitions/460.html)
* [CWE-476 – Accesarea memoriei printr-un pointer nul](https://cwe.mitre.org/data/definitions/476.html)
* [CWE-478 – Lipsa cazului implicit într-o expresie cu mai multe condiții](https://cwe.mitre.org/data/definitions/478.html)
* [CWE-484 – Omiterea instrucțiunii break într-o structură switch](https://cwe.mitre.org/data/definitions/484.html)
* [CWE-550 – Mesaj de eroare de la server care conține date sensibile](https://cwe.mitre.org/data/definitions/550.html)
* [CWE-636 – Permiterea unei operațiuni după eșecul verificării (fail open)](https://cwe.mitre.org/data/definitions/636.html)
* [CWE-703 – Verificarea sau tratarea incorectă a situațiilor excepționale](https://cwe.mitre.org/data/definitions/703.html)
* [CWE-754 – Verificarea incorectă a situațiilor neobișnuite sau excepționale](https://cwe.mitre.org/data/definitions/754.html)
* [CWE-755 – Tratarea incorectă a situațiilor excepționale](https://cwe.mitre.org/data/definitions/755.html)
* [CWE-756 – Lipsa unei pagini de eroare proprii](https://cwe.mitre.org/data/definitions/756.html)
