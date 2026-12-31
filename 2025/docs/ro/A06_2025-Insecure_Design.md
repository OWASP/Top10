# A06:2025 Proiectare nesigură ![](../assets/TOP_10_Icons_Final_Insecure_Design.png){: style="height:80px;width:80px" align="right"}

## Context

Proiectarea nesigură coboară de pe locul 4 pe 6, după ce **[A02:2025 – Setări de securitate greșite](A02_2025-Security_Misconfiguration.md)** și **[A03:2025 – Probleme în lanțul de aprovizionare cu software](A03_2025-Software_Supply_Chain_Failures.md)** au urcat în clasament. De când am introdus categoria în 2021, echipele au făcut progrese vizibile în analiza amenințărilor și acordă mai multă atenție proiectării sigure.

Categoria cuprinde greșeli de proiectare și arhitectură, inclusiv în regulile după care funcționează aplicația. De exemplu, echipa poate omite să precizeze ce treceri de la o stare la alta trebuie interzise. Recomandăm analiza amenințărilor, modele de proiectare sigură și arhitecturi de referință. Securitatea începe când scrii cerințele și proiectezi aplicația, înainte de prima linie de cod. Vezi **[Cum creezi un program modern de securitate a aplicațiilor – Planificare și proiectare](0x03_2025-Establishing_a_Modern_Application_Security_Program.md#planificare-si-proiectare)**.

Printre exemple se numără stocarea neprotejată a datelor de autentificare (CWE-256), gestionarea greșită a drepturilor (CWE-269), încărcarea fără restricții a fișierelor periculoase (CWE-434), încălcarea limitei dintre zone cu niveluri de încredere diferite (CWE-501) și protejarea insuficientă a datelor de autentificare (CWE-522).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>39</td></tr>
  <tr><td>Incidență maximă</td><td>22,18%</td></tr>
  <tr><td>Incidență medie</td><td>1,86%</td></tr>
  <tr><td>Acoperire maximă</td><td>88,76%</td></tr>
  <tr><td>Acoperire medie</td><td>35,18%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>6,96</td></tr>
  <tr><td>Impact mediu ponderat</td><td>4,05</td></tr>
  <tr><td>Total cazuri</td><td>729.882</td></tr>
  <tr><td>Total CVE</td><td>7.647</td></tr>
</table>

## Descriere

Proiectarea este nesigură când măsurile de protecție prevăzute lipsesc sau nu sunt eficiente. Aceasta este una dintre cauzele riscurilor din Top 10, dar nu explică toate celelalte categorii.

O greșeală de proiectare și una de programare apar în etape diferite, au cauze diferite și cer soluții diferite. Chiar și un proiect sigur poate deveni vulnerabil printr-o greșeală de programare. Invers, dacă proiectul omite o verificare esențială, programatorii pot urma întocmai proiectul și tot vor livra o aplicație vulnerabilă.

Un motiv frecvent este că echipa nu a evaluat riscurile pentru activitatea organizației. În lipsa acestei evaluări, este greu să decidă de câtă protecție are nevoie sistemul. Trei aspecte sunt esențiale.

### Cerințe și resurse

Stabilește împreună cu reprezentanții organizației cum trebuie să funcționeze aplicația și ce reguli trebuie să respecte. Precizează cum vei proteja confidențialitatea, integritatea, disponibilitatea și autenticitatea datelor. Estimează cât de expusă va fi aplicația. Dacă mai mulți clienți folosesc aceeași infrastructură, stabilește ce măsuri de izolare sunt necesare pe lângă controlul accesului.

Documentează cerințele tehnice de securitate, atât pe cele funcționale, cât și pe cele nefuncționale. Negociază bugetul pentru proiectare, dezvoltare, testare și exploatare, inclusiv pentru securitate.

### Proiectare sigură

Analizează permanent amenințările. Proiectează și testează aplicația astfel încât să reziste metodelor de atac cunoscute. Când discutați detaliile unei cerințe, verificați dacă se schimbă traseul datelor, regulile de acces sau alte protecții.

Pentru fiecare funcție, descrie ce se întâmplă în mod normal și ce trebuie să se întâmple când ceva merge prost. Asigură-te că persoanele responsabile și cele afectate înțeleg și acceptă ambele variante. Verifică dacă presupunerile și condițiile de la care ați pornit rămân corecte și potrivite. Stabilește cum le veți verifica și cum va impune aplicația condițiile necesare. Notează rezultatele în descrierea cerinței.

Învățați din greșeli și recompensați îmbunătățirile. Proiectarea sigură ține de felul în care lucrează echipa zi de zi. Nu o poți adăuga la final instalând un instrument.

### Securitatea pe tot parcursul dezvoltării

Oferă echipei modele sigure de proiectare, componente verificate, instrumente potrivite și proceduri ușor de urmat. Analizează amenințările și folosește concluziile investigațiilor de după incidente pentru a îmbunătăți procesul. Implică specialiștii în securitate de la început, pe parcursul proiectului și în timpul întreținerii. [OWASP SAMM](https://owaspsamm.org/) te poate ajuta să organizezi aceste activități.

Dezvoltatorii au un rol important, adesea subestimat. Încurajează-i să își asume responsabilitatea și să reducă riscurile din timp. Discuțiile regulate despre amenințări îi ajută să țină cont de securitate în toate deciziile importante de proiectare.

## Cum poți preveni problema

* Organizează dezvoltarea împreună cu specialiștii în securitatea aplicațiilor. Cere-le ajutorul când evaluezi și proiectezi măsurile de securitate și de protecție a vieții private.
* Creează și folosește o bibliotecă de modele de proiectare sigură și componente verificate, ușor de integrat.
* Analizează amenințările care vizează autentificarea, controlul accesului, regulile de funcționare și operațiunile esențiale.
* Folosește aceste discuții și ca exerciții de instruire.
* Include cerințele și măsurile de securitate în descrierea fiecărei funcții din perspectiva utilizatorului.
* Verifică la fiecare nivel, de la interfață până la server, dacă datele și operațiunile au sens în contextul respectiv.
* Scrie teste unitare și de integrare pentru a verifica dacă operațiunile critice rezistă amenințărilor identificate. Pentru fiecare nivel descrie atât utilizarea normală, cât și abuzurile posibile.
* Separă componentele la nivel de sistem și de rețea, în funcție de expunere și de protecția necesară.
* Proiectează toate nivelurile astfel încât clienții care folosesc aceeași infrastructură să fie bine izolați între ei.

## Exemple de atacuri

**Exemplul 1.** Pentru a recupera accesul la cont, utilizatorul răspunde la întrebări personale. Și alte persoane pot cunoaște răspunsurile, așa că ele nu dovedesc identitatea. NIST 800-63B, OWASP ASVS și OWASP Top 10 exclud această metodă. Înlocuiește-o cu o procedură mai sigură.

**Exemplul 2.** Un lanț de cinematografe oferă reduceri de grup și cere avans numai pentru grupuri de peste 15 persoane. Dacă aplicația verifică doar fiecare rezervare în parte, cineva ar putea bloca 600 de locuri în toate cinematografele prin câteva cereri. Lanțul ar pierde o parte importantă din încasări.

**Exemplul 3.** Site-ul unui comerciant nu împiedică programele automate să cumpere plăci video performante pentru revânzare la licitații. Cumpărătorii obișnuiți nu mai găsesc plăci la niciun preț. Reputația producătorului și a magazinului are de suferit. O protecție împotriva automatizării și reguli care țin cont, de exemplu, de comenzile plasate la câteva secunde după apariția stocului pot ajuta la identificarea și respingerea cumpărăturilor automate.

## Referințe

* [OWASP Cheat Sheet: Secure Design Principles](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html)
* [OWASP SAMM: Design | Secure Architecture](https://owaspsamm.org/model/design/secure-architecture/)
* [OWASP SAMM: Design | Threat Assessment](https://owaspsamm.org/model/design/threat-assessment/)
* [NIST – Guidelines on Minimum Standards for Developer Verification of Software](https://www.nist.gov/publications/guidelines-minimum-standards-developer-verification-software)
* [The Threat Modeling Manifesto](https://threatmodelingmanifesto.org/)
* [Awesome Threat Modeling](https://github.com/hysnsec/awesome-threat-modelling)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-73 – Controlul din exterior al numelui sau al căii unui fișier](https://cwe.mitre.org/data/definitions/73.html)
* [CWE-183 – Listă prea permisivă de valori acceptate](https://cwe.mitre.org/data/definitions/183.html)
* [CWE-256 – Stocarea neprotejată a datelor de autentificare](https://cwe.mitre.org/data/definitions/256.html)
* [CWE-266 – Acordarea greșită a drepturilor](https://cwe.mitre.org/data/definitions/266.html)
* [CWE-269 – Gestionarea incorectă a drepturilor](https://cwe.mitre.org/data/definitions/269.html)
* [CWE-286 – Gestionarea incorectă a utilizatorilor](https://cwe.mitre.org/data/definitions/286.html)
* [CWE-311 – Lipsa criptării datelor sensibile](https://cwe.mitre.org/data/definitions/311.html)
* [CWE-312 – Stocarea în clar a informațiilor sensibile](https://cwe.mitre.org/data/definitions/312.html)
* [CWE-313 – Stocarea în clar într-un fișier sau pe disc](https://cwe.mitre.org/data/definitions/313.html)
* [CWE-316 – Date sensibile păstrate în clar în memorie](https://cwe.mitre.org/data/definitions/316.html)
* [CWE-362 – Acces simultan la o resursă comună fără sincronizare corectă (race condition)](https://cwe.mitre.org/data/definitions/362.html)
* [CWE-382 – Folosirea metodei System.exit() în J2EE](https://cwe.mitre.org/data/definitions/382.html)
* [CWE-419 – Canal principal neprotejat](https://cwe.mitre.org/data/definitions/419.html)
* [CWE-434 – Încărcarea fără restricții a fișierelor de tip periculos](https://cwe.mitre.org/data/definitions/434.html)
* [CWE-436 – Interpretări contradictorii ale acelorași date](https://cwe.mitre.org/data/definitions/436.html)
* [CWE-444 – Interpretarea diferită a aceleiași cereri HTTP (HTTP Request Smuggling)](https://cwe.mitre.org/data/definitions/444.html)
* [CWE-451 – Prezentarea înșelătoare a informațiilor esențiale în interfață](https://cwe.mitre.org/data/definitions/451.html)
* [CWE-454 – Inițializarea din exterior a variabilelor sau a depozitelor de date de încredere](https://cwe.mitre.org/data/definitions/454.html)
* [CWE-472 – Control din exterior asupra unui parametru web considerat imposibil de modificat](https://cwe.mitre.org/data/definitions/472.html)
* [CWE-501 – Încălcarea limitei dintre zone cu niveluri diferite de încredere](https://cwe.mitre.org/data/definitions/501.html)
* [CWE-522 – Protecție insuficientă a datelor de autentificare](https://cwe.mitre.org/data/definitions/522.html)
* [CWE-525 – Păstrarea datelor sensibile în memoria cache a browserului](https://cwe.mitre.org/data/definitions/525.html)
* [CWE-539 – Cookie-uri persistente care conțin date sensibile](https://cwe.mitre.org/data/definitions/539.html)
* [CWE-598 – Date sensibile în parametrii unei cereri GET](https://cwe.mitre.org/data/definitions/598.html)
* [CWE-602 – Aplicarea doar pe client a regulilor de securitate ale serverului](https://cwe.mitre.org/data/definitions/602.html)
* [CWE-628 – Apelarea unei funcții cu argumente specificate greșit](https://cwe.mitre.org/data/definitions/628.html)
* [CWE-642 – Controlul din exterior al datelor esențiale despre starea aplicației](https://cwe.mitre.org/data/definitions/642.html)
* [CWE-646 – Încredere în numele sau extensia unui fișier primit din exterior](https://cwe.mitre.org/data/definitions/646.html)
* [CWE-653 – Izolare insuficientă între componente](https://cwe.mitre.org/data/definitions/653.html)
* [CWE-656 – Securitate bazată pe ascunderea modului de funcționare](https://cwe.mitre.org/data/definitions/656.html)
* [CWE-657 – Încălcarea principiilor de proiectare sigură](https://cwe.mitre.org/data/definitions/657.html)
* [CWE-676 – Folosirea unei funcții potențial periculoase](https://cwe.mitre.org/data/definitions/676.html)
* [CWE-693 – Defectarea unui mecanism de protecție](https://cwe.mitre.org/data/definitions/693.html)
* [CWE-799 – Control insuficient al frecvenței interacțiunilor](https://cwe.mitre.org/data/definitions/799.html)
* [CWE-807 – Decizie de securitate bazată pe date din surse nesigure](https://cwe.mitre.org/data/definitions/807.html)
* [CWE-841 – Aplicarea incorectă a ordinii obligatorii a operațiunilor](https://cwe.mitre.org/data/definitions/841.html)
* [CWE-1021 – Restricții insuficiente asupra straturilor sau cadrelor afișate în interfață](https://cwe.mitre.org/data/definitions/1021.html)
* [CWE-1022 – Legătură către o destinație nesigură cu acces la window.opener](https://cwe.mitre.org/data/definitions/1022.html)
* [CWE-1125 – Prea multe puncte expuse atacurilor](https://cwe.mitre.org/data/definitions/1125.html)
