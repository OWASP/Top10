# A02:2025 Setări de securitate greșite ![](../assets/TOP_10_Icons_Final_Security_Misconfiguration.png){: style="height:80px;width:80px" align="right"}

## Context

Categoria urcă de pe locul 5 pe locul 2. Toate aplicațiile testate aveau cel puțin o setare greșită. Incidența medie a fost de 3,00%, cu peste 719.000 de cazuri raportate. Tot mai multe programe oferă numeroase opțiuni de configurare, ceea ce ajută la explicarea acestei creșteri.

Două exemple sunt problemele generale de configurare (CWE-16) și restricțiile insuficiente asupra referințelor la entități XML externe (XXE, CWE-611).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>16</td></tr>
  <tr><td>Incidență maximă</td><td>27,70%</td></tr>
  <tr><td>Incidență medie</td><td>3,00%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>52,35%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,96</td></tr>
  <tr><td>Impact mediu ponderat</td><td>3,97</td></tr>
  <tr><td>Total cazuri</td><td>719.084</td></tr>
  <tr><td>Total CVE</td><td>1.375</td></tr>
</table>

## Descriere

O setare greșită a unui sistem, a unei aplicații sau a unui serviciu în cloud poate crea o vulnerabilitate.

Verifică dacă te afli în vreuna dintre situațiile următoare.

* Unele componente ale aplicației au rămas neprotejate sau permisiunile serviciilor din cloud sunt greșite.
* Au rămas active porturi, servicii, pagini, conturi, instrumente de testare sau drepturi inutile.
* Conturile instalate implicit sunt active și au încă parolele inițiale.
* Nu există un filtru central pentru mesajele de eroare prea detaliate. Utilizatorii văd, de exemplu, șirul de apeluri care a dus la eroare.
* După o actualizare, funcțiile noi de securitate sunt dezactivate sau configurate nesigur.
* Pentru a păstra compatibilitatea cu versiunile vechi, echipa acceptă setări nesigure.
* Serverele de aplicații, cadrele de dezvoltare precum Struts, Spring și ASP.NET, bibliotecile sau bazele de date au setări nesigure.
* Serverul omite antetele sau directivele de securitate ori le trimite cu valori nesigure.

Riscul crește dacă echipele nu urmează o procedură comună, pe care să o poată repeta la fiecare instalare.

## Cum poți preveni problema

Stabilește o procedură pentru instalarea în siguranță a aplicației.

* Automatizează configurarea ca să poți pregăti rapid un mediu nou și bine protejat. Aplică aceleași setări în mediile de dezvoltare, testare și producție. Folosește date de autentificare diferite în fiecare.
* Instalează numai ce este necesar. Elimină funcțiile, componentele, cadrele de dezvoltare, documentația și exemplele nefolosite.
* La fiecare buletin de securitate, actualizare sau corecție, verifică setările relevante și schimbă-le dacă este nevoie. Vezi [A03 – Probleme în lanțul de aprovizionare cu software](A03_2025-Software_Supply_Chain_Failures.md). Verifică și permisiunile de stocare în cloud, inclusiv pentru spațiile de stocare S3.
* Izolează componentele aplicației și clienții care folosesc aceeași infrastructură. Poți folosi segmente de rețea, containere, grupuri de securitate în cloud și liste de control al accesului (ACL).
* Trimite aplicațiilor client instrucțiuni de securitate, de exemplu prin antete HTTP.
* Verifică automat dacă setările protejează eficient fiecare mediu.
* Adaugă din timp un filtru central care să oprească mesajele de eroare prea detaliate, ca măsură suplimentară.
* Dacă nu poți automatiza verificările, fă-le manual cel puțin o dată pe an.
* Folosește autentificarea printr-un furnizor de identitate de încredere, date de acces temporare sau rolurile oferite de platformă. Evită să scrii chei permanente sau alte secrete în cod, în fișierele de configurare ori în procesele automate de livrare.

## Exemple de atacuri

**Exemplul 1.** Pe serverul de producție rămân aplicațiile demonstrative instalate odată cu serverul. Unele au vulnerabilități cunoscute. Dacă una este consola de administrare și conturile au rămas neschimbate, cineva poate prelua controlul folosind parola implicită.

**Exemplul 2.** Serverul afișează conținutul directoarelor. O persoană găsește și descarcă fișierele Java compilate. După decompilare, observă în cod o problemă gravă de control al accesului.

**Exemplul 3.** Serverul le arată utilizatorilor mesaje de eroare detaliate, inclusiv apelurile care au dus la eroare. Acestea pot dezvălui informații sensibile, cum ar fi versiunile unor componente cu vulnerabilități cunoscute.

**Exemplul 4.** Un furnizor de servicii în cloud permite implicit accesul de pe internet la fișierele partajate. Astfel, date sensibile pot deveni publice.

## Referințe

* [OWASP Testing Guide: Configuration Management](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README)
* [OWASP Testing Guide: Testing for Error Codes](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling)
* [Application Security Verification Standard V13 Configuration](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x22-V13-Configuration.md)
* [NIST Guide to General Server Hardening](https://csrc.nist.gov/publications/detail/sp/800-123/final)
* [CIS Security Configuration Guides/Benchmarks](https://www.cisecurity.org/cis-benchmarks/)
* [Amazon S3 Bucket Discovery and Enumeration](https://blog.websecurify.com/2017/10/aws-s3-bucket-discovery.html)
* ScienceDirect: Security Misconfiguration

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-5 – J2EE transmite date fără criptare](https://cwe.mitre.org/data/definitions/5.html)
* [CWE-11 – ASP.NET generează o versiune pentru depanare](https://cwe.mitre.org/data/definitions/11.html)
* [CWE-13 – Parolă în fișierul de configurare ASP.NET](https://cwe.mitre.org/data/definitions/13.html)
* [CWE-15 – Modificarea din exterior a unei setări a sistemului sau a configurației](https://cwe.mitre.org/data/definitions/15.html)
* [CWE-16 – Probleme de configurare](https://cwe.mitre.org/data/definitions/16.html)
* [CWE-260 – Parolă în fișierul de configurare](https://cwe.mitre.org/data/definitions/260.html)
* [CWE-315 – Date sensibile păstrate în clar într-un cookie](https://cwe.mitre.org/data/definitions/315.html)
* [CWE-489 – Cod de depanare rămas activ](https://cwe.mitre.org/data/definitions/489.html)
* [CWE-526 – Expunerea informațiilor sensibile prin variabile de mediu](https://cwe.mitre.org/data/definitions/526.html)
* [CWE-547 – Constante relevante pentru securitate scrise direct în cod](https://cwe.mitre.org/data/definitions/547.html)
* [CWE-611 – Restricții insuficiente asupra referințelor la entități XML externe](https://cwe.mitre.org/data/definitions/611.html)
* [CWE-614 – Cookie sensibil fără atributul Secure într-o sesiune HTTPS](https://cwe.mitre.org/data/definitions/614.html)
* [CWE-776 – Restricții insuficiente asupra referințelor recursive din definițiile DTD (extinderea entităților XML)](https://cwe.mitre.org/data/definitions/776.html)
* [CWE-942 – Reguli prea permisive pentru accesul din domenii nesigure](https://cwe.mitre.org/data/definitions/942.html)
* [CWE-1004 – Cookie sensibil fără atributul HttpOnly](https://cwe.mitre.org/data/definitions/1004.html)
* [CWE-1174 – Validarea incorectă a modelului în configurația ASP.NET](https://cwe.mitre.org/data/definitions/1174.html)
