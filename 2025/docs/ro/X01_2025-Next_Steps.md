# Pașii următori

OWASP Top 10 se limitează la cele mai importante zece riscuri. La fiecare ediție discutăm pe larg și despre probleme care rămân la un pas de includerea în listă. În final, alte riscuri se dovedesc mai răspândite și au un impact mai mare.

Merită să verifici dacă întâmpini următoarele trei probleme și să le remediezi. Ele sunt importante în special pentru organizațiile care își dezvoltă programul de securitate a aplicațiilor, pentru firmele de consultanță și pentru furnizorii care vor ca instrumentele lor să acopere mai multe riscuri.

## X01:2025 Aplicații care nu rezistă la incidente

### Context

În 2021, categoria se numea „Întreruperea serviciului” (Denial of Service). Acea denumire descria efectul. Acum ne concentrăm asupra cauzelor care împiedică aplicația să facă față problemelor și să își revină. Scorul a fost foarte apropiat de cel pentru A10:2025 – Tratarea greșită a situațiilor excepționale.

Exemplele includ consumul necontrolat de resurse (CWE-400), tratarea greșită a datelor care se extind foarte mult la decomprimare (CWE-409), apelurile recursive necontrolate (CWE-674) și buclele a căror condiție de oprire nu poate fi îndeplinită (CWE-835).

### Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>16</td></tr>
  <tr><td>Incidență maximă</td><td>20,05%</td></tr>
  <tr><td>Incidență medie</td><td>4,55%</td></tr>
  <tr><td>Acoperire maximă</td><td>86,01%</td></tr>
  <tr><td>Acoperire medie</td><td>41,47%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,92</td></tr>
  <tr><td>Impact mediu ponderat</td><td>3,49</td></tr>
  <tr><td>Total cazuri</td><td>865.066</td></tr>
  <tr><td>Total CVE</td><td>4.423</td></tr>
</table>

### Descriere

O aplicație rezilientă poate face față suprasolicitării, defecțiunilor și situațiilor rare și își poate reveni după o întrerupere. Dacă nu face față lipsei de resurse sau altor condiții neprevăzute, cel mai des serviciul devine indisponibil. Datele se pot deteriora, informațiile sensibile pot deveni publice, o defecțiune poate provoca altele, iar unele măsuri de securitate pot fi ocolite.

Și [erorile de gestionare a memoriei (X02:2025)](#x022025-erori-de-gestionare-a-memoriei) pot opri aplicația sau chiar întregul sistem.

### Cum poți preveni problema

Stabilește încă de la proiectare cum va reacționa sistemul la o defecțiune și cum își va relua activitatea.

* Impune limite și cote de resurse. Pregătește trecerea automată la un sistem de rezervă, mai ales pentru operațiunile costisitoare.
* Identifică paginile care consumă multă memorie sau timp de procesor. Evită să expui funcții inutile sau costisitoare utilizatorilor necunoscuți ori celor în care nu ai încredere.
* Acceptă numai date care respectă regulile și limitele de dimensiune stabilite. Testează atent aceste verificări.
* Limitează dimensiunea răspunsurilor. Prelucrează-le pe server înainte să le trimiți clientului.
* Refuză implicit accesul. La o eroare, oprește operațiunea în siguranță și anulează modificările făcute.
* Evită să blochezi firele de execuție care prelucrează cereri în așteptarea altor operațiuni. Folosește apeluri asincrone, durate maxime de așteptare și limite pentru numărul de operațiuni simultane.
* Testează atent ce se întâmplă la fiecare eroare.
* Întrerupe temporar apelurile către un serviciu care nu răspunde (circuit breaker). Izolează resursele componentelor (bulkhead), stabilește reguli pentru reîncercări și menține funcțiile esențiale când celelalte nu sunt disponibile.
* Testează performanța și comportamentul la încărcare mare. Dacă organizația acceptă riscul, simulează controlat defecțiuni pentru a verifica reacția sistemului.
* Include componente de rezervă acolo unde este util și îți permite bugetul.
* Urmărește starea sistemului, asigură-te că poți afla cauzele problemelor și configurează alerte.
* Filtrează adresele sursă nevalide conform RFC 2267.
* Blochează rețelele cunoscute de dispozitive controlate de atacatori, folosind caracteristici tehnice, adrese IP sau analiza comportamentului în timp real.
* Poți cere clientului să efectueze un mic calcul înainte de o operațiune costisitoare (proof of work). Efortul ar trebui să fie mic pentru un utilizator obișnuit, dar semnificativ pentru un program care trimite foarte multe cereri. Crește dificultatea când sistemul este încărcat, mai ales pentru clienții suspecți.
* Stabilește pe server o durată maximă a sesiunii și un termen de expirare după o perioadă de inactivitate.
* Limitează volumul datelor păstrate pentru fiecare sesiune.

### Exemple de atacuri

**Exemplul 1.** Atacatorii consumă intenționat resursele aplicației. Memoria sau discul se umple, procesorul ajunge la capacitate maximă ori sunt deschise prea multe conexiuni. Serviciul devine indisponibil.

**Exemplul 2.** Trimiterea unor date de intrare neobișnuite, în multe variante, provoacă răspunsuri care perturbă regulile de funcționare ale aplicației.

**Exemplul 3.** Atacatorii scot din funcțiune un API sau alt serviciu extern de care depinde aplicația. Aceasta nu poate continua să funcționeze.

### Referințe

* [OWASP Cheat Sheet: Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
* [OWASP MASVS‑RESILIENCE](https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/)
* [ASP.NET Core Best Practices (Microsoft)](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/best-practices?view=aspnetcore-9.0)
* [Resilience in Microservices: Bulkhead vs Circuit Breaker (Parser)](https://medium.com/@parserdigital/resilience-in-microservices-bulkhead-vs-circuit-breaker-54364c1f9d53)
* [Bulkhead Pattern (Geeks for Geeks)](https://www.geeksforgeeks.org/system-design/bulkhead-pattern/)
* [NIST Cybersecurity Framework (CSF)](https://www.nist.gov/cyberframework)
* [Avoid Blocking Calls: Go Async in Java (Devlane)](https://www.devlane.com/blog/avoid-blocking-calls-go-async-in-java)

### Tipuri de slăbiciuni asociate (CWE)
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

## X02:2025 Erori de gestionare a memoriei

### Context

Java, C#, JavaScript și TypeScript în Node.js, Go și partea sigură a limbajului Rust oferă protecții pentru accesul la memorie. Problemele apar mai des în limbaje precum C și C++, în care programatorii gestionează direct memoria.

Categoria a primit cel mai mic scor în sondaj și un scor scăzut în analiza datelor, deși ocupă locul al treilea după numărul de vulnerabilități CVE asociate. Credem că explicația este predominanța aplicațiilor web față de programele instalate pe calculator. Vulnerabilitățile de memorie primesc adesea scoruri CVSS foarte mari.

### Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>24</td></tr>
  <tr><td>Incidență maximă</td><td>2,96%</td></tr>
  <tr><td>Incidență medie</td><td>1,13%</td></tr>
  <tr><td>Acoperire maximă</td><td>55,62%</td></tr>
  <tr><td>Acoperire medie</td><td>28,45%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>6,75</td></tr>
  <tr><td>Impact mediu ponderat</td><td>4,82</td></tr>
  <tr><td>Total cazuri</td><td>220.414</td></tr>
  <tr><td>Total CVE</td><td>30.978</td></tr>
</table>

### Descriere

Când aplicația trebuie să își gestioneze singură memoria, este ușor să apară greșeli. Tot mai multe echipe aleg limbaje cu protecții integrate. Totuși, multe sisteme vechi sunt încă în funcțiune, iar unele sisteme noi care lucrează direct cu echipamentele necesită limbaje fără asemenea protecții. Aplicațiile web comunică și cu sisteme centrale de calcul, dispozitive conectate la internet (IoT) și programe interne ale dispozitivelor (firmware) care își gestionează singure memoria.

Două exemple sunt copierea datelor fără verificarea spațiului disponibil (CWE-120) și depășirea unei zone de memorie tampon de pe stivă (CWE-121).

Erorile pot apărea când programul face una dintre următoarele operațiuni.

* Alocă prea puțină memorie pentru o variabilă.
* Acceptă date neverificate care depășesc limitele unei zone de memorie alocate dinamic (heap), ale stivei (stack) sau ale unei zone tampon (buffer).
* Încearcă să păstreze o valoare prea mare pentru tipul variabilei.
* Folosește memorie sau adrese care nu i-au fost alocate.
* Greșește limita cu o unitate, de exemplu numărând de la 1 în loc de 0.
* Accesează un obiect după ce memoria lui a fost eliberată.
* Folosește variabile neinițializate.
* Nu eliberează memoria de care nu mai are nevoie sau consumă din greșeală toată memoria disponibilă și se oprește.

Aceste erori pot opri aplicația sau întregul sistem. Vezi și [X01:2025 – Aplicații care nu rezistă la incidente](#x012025-aplicatii-care-nu-rezista-la-incidente).

### Cum poți preveni problema

Cea mai bună măsură este alegerea unui limbaj care protejează accesul la memorie, cum ar fi Rust, Java, Go, C#, Python, Swift, Kotlin sau JavaScript. Pentru proiecte noi, explică organizației de ce merită investiția în învățarea unui astfel de limbaj. Dacă refaci întreaga aplicație, propune rescrierea într-un asemenea limbaj când este posibil și practic.

Dacă nu poți schimba limbajul, aplică următoarele măsuri.

* Activează protecțiile disponibile pe server, inclusiv distribuirea aleatorie a zonelor de memorie (ASLR), prevenirea executării datelor (DEP) și protecția împotriva suprascrierii mecanismului de tratare a excepțiilor (SEHOP).
* Urmărește dacă aplicația păstrează memorie pe care nu o mai folosește.
* Verifică atent toate datele primite și respinge tot ce nu corespunde cerințelor.
* Studiază limbajul și alcătuiește o listă de funcții riscante și alternative mai sigure. Distribuie lista echipei și include-o în standardul de programare sigură. De exemplu, în C analizează folosirea funcțiilor cu limită explicită, precum `strncpy()` și `strncat()`, în locul `strcpy()` și `strcat()`. Verifică atent limitele și terminarea șirurilor.
* Folosește bibliotecile de protecție a memoriei disponibile, de exemplu Safestringlib sau SafeStr.
* Când poți, alege șiruri și zone tampon gestionate de biblioteci, în locul lucrului direct cu tablouri și pointeri.
* Urmează cursuri de programare sigură pentru limbajul tău. Cere instructorului să trateze în special erorile de memorie.
* Verifică manual codul, folosește analiza statică sau combină metodele.
* Folosește instrumente de protecție a memoriei precum StackShield, StackGuard și Libsafe.
* Testează fiecare intrare în sistem cu date variate și neașteptate (fuzzing).
* Când comanzi un test de penetrare, cere atenție specială pentru gestionarea memoriei.
* Remediază toate erorile **și avertismentele** compilatorului, chiar dacă programul se compilează.
* Verifică periodic infrastructura, instalează corecțiile și întărește configurația de securitate.
* Monitorizează infrastructura pentru a depista probleme de memorie și alte defecțiuni.
* Ia în calcul folosirea unor [valori de control numite „canari”](https://en.wikipedia.org/wiki/Buffer_overflow_protection#Canaries) care ajută la detectarea suprascrierii stivei.

### Exemple de atacuri

**Exemplul 1. Depășirea unei zone tampon.** Un câmp primește mai multe date decât încap în memoria rezervată variabilei. Datele în plus pot suprascrie alte informații de pe stivă, inclusiv adrese folosite la execuție. În cazuri grave, programul poate ajunge să ruleze instrucțiuni introduse de un atacator.

**Exemplul 2. Folosirea memoriei după eliberare (Use-After-Free, UAF).** Această problemă apare destul de des în rapoartele din programele de recompensare pentru erori din browsere. De exemplu, un browser care rulează JavaScript poate elibera memoria unui element al paginii (DOM), păstrând din greșeală o referință la el. Dacă spațiul este refolosit pentru un alt obiect, referința veche indică acum alte date. Când acestea sunt controlate de un atacator, browserul poate ajunge să execute cod nedorit.

**Exemplul 3. Format de text necontrolat.** Un serviciu de rețea transmite datele utilizatorului direct funcției de jurnalizare, fără verificare și fără un format fix. Funcția poate interpreta porțiuni din text ca instrucțiuni de formatare. Această greșeală poate dezvălui sau modifica date din memorie. Folosește un format fix și transmite textul utilizatorului ca valoare separată.

Browserele moderne combină mai multe protecții, inclusiv [izolarea proceselor](https://www.geeksforgeeks.org/ethical-hacking/what-is-browser-sandboxing/#types-of-browser-sandboxing), ASLR, DEP/NX, RELRO și PIE. Aceste măsuri fac dificilă exploatarea unei erori de memorie într-un browser.

### Referințe

* [OWASP community pages: Memory leak,](https://owasp.org/www-community/vulnerabilities/Memory_leak) [Doubly freeing memory,](https://owasp.org/www-community/vulnerabilities/Doubly_freeing_memory) [& Buffer Overflow](https://owasp.org/www-community/vulnerabilities/Buffer_Overflow)
* [Awesome Fuzzing: a list of fuzzing resources](https://github.com/secfigo/Awesome-Fuzzing)
* [Project Zero Blog](https://googleprojectzero.blogspot.com)
* [Microsoft MSRC Blog](https://www.microsoft.com/en-us/msrc/blog)

### Tipuri de slăbiciuni asociate (CWE)
* [CWE-14 – Compilatorul elimină codul care șterge conținutul zonelor tampon](https://cwe.mitre.org/data/definitions/14.html)
* [CWE-119 – Operații care depășesc limitele unei zone tampon](https://cwe.mitre.org/data/definitions/119.html)
* [CWE-120 – Copierea datelor fără verificarea dimensiunii lor (depășirea zonei tampon)](https://cwe.mitre.org/data/definitions/120.html)
* [CWE-121 – Depășirea unei zone tampon de pe stivă](https://cwe.mitre.org/data/definitions/121.html)
* [CWE-122 – Depășirea unei zone tampon din memoria alocată dinamic](https://cwe.mitre.org/data/definitions/122.html)
* [CWE-124 – Scriere înainte de începutul zonei tampon](https://cwe.mitre.org/data/definitions/124.html)
* [CWE-125 – Citire în afara limitelor alocate](https://cwe.mitre.org/data/definitions/125.html)
* [CWE-126 – Citire dincolo de capătul zonei tampon](https://cwe.mitre.org/data/definitions/126.html)
* [CWE-190 – Depășirea limitei superioare a unui număr întreg](https://cwe.mitre.org/data/definitions/190.html)
* [CWE-191 – Depășirea limitei inferioare a unui număr întreg](https://cwe.mitre.org/data/definitions/191.html)
* [CWE-196 – Eroare la conversia unui număr fără semn într-unul cu semn](https://cwe.mitre.org/data/definitions/196.html)
* [CWE-367 – Modificarea unei resurse între verificare și folosire (TOCTOU)](https://cwe.mitre.org/data/definitions/367.html)
* [CWE-415 – Eliberarea aceleiași zone de memorie de două ori](https://cwe.mitre.org/data/definitions/415.html)
* [CWE-416 – Folosirea memoriei după eliberare](https://cwe.mitre.org/data/definitions/416.html)
* [CWE-457 – Folosirea unei variabile neinițializate](https://cwe.mitre.org/data/definitions/457.html)
* [CWE-459 – Curățare incompletă după o operațiune](https://cwe.mitre.org/data/definitions/459.html)
* [CWE-467 – Folosirea operatorului sizeof() pe un tip pointer](https://cwe.mitre.org/data/definitions/467.html)
* [CWE-787 – Scriere în afara limitelor alocate](https://cwe.mitre.org/data/definitions/787.html)
* [CWE-788 – Accesarea memoriei de după capătul zonei tampon](https://cwe.mitre.org/data/definitions/788.html)
* [CWE-824 – Accesarea unui pointer neinițializat](https://cwe.mitre.org/data/definitions/824.html)

## X03:2025 Încredere excesivă în codul generat de IA („vibe coding”)

### Context

Inteligența artificială (IA) este folosită tot mai mult, inclusiv de dezvoltatori. La data acestei ediții nu existau coduri CVE sau CWE dedicate codului generat de IA. Totuși, studiile semnalau că acesta conține adesea mai multe vulnerabilități decât codul scris de oameni.

### Descriere

Unii dezvoltatori folosesc IA pentru sugestii. Alții lasă IA să scrie cod care ajunge în proiect aproape fără verificare umană, o practică numită adesea „vibe coding”. Copierea fără verificare a codului de pe bloguri sau forumuri a fost întotdeauna riscantă. Generarea automată amplifică problema. Exemplele de cod sigur și bine scris sunt rare, iar modelul poate să le acorde prea puțină importanță.

### Cum poți preveni problema

* **Răspunzi pentru tot codul pe care îl adaugi în proiect.** Trebuie să îl poți citi și înțelege în întregime, inclusiv când provine de la un sistem de IA sau de pe un forum.
* Verifică atent tot codul scris cu ajutorul IA. Caută vulnerabilități atât manual, cât și cu instrumente dedicate, cum sunt cele de analiză statică. Consultă [ghidul OWASP pentru verificarea securității codului](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html).
* Ideal, scrie tu codul, cere sugestii de îmbunătățire, verifică modificările propuse și cere corecturi până când rezultatul este satisfăcător.
* Ia în calcul un server care caută informații relevante înainte ca modelul să genereze răspunsul (RAG). Pune-i la dispoziție exemple sigure, verificate de echipă, și documentația internă. Configurează-l să aplice regulile și standardele organizației.
* Analizează achiziționarea unor instrumente care protejează datele personale și securitatea în sistemele de IA folosite.
* Ia în calcul un sistem privat de IA. Cere garanții contractuale, inclusiv privind confidențialitatea, că furnizorul nu va folosi pentru antrenare datele, întrebările, codul sau alte informații sensibile ale organizației.
* Poți instala între mediul de dezvoltare (IDE) și IA un server care folosește Model Context Protocol (MCP). Configurează-l să impună utilizarea instrumentelor de securitate alese de organizație.
* Include în ciclul de dezvoltare reguli și proceduri care arată dezvoltatorilor și celorlalți angajați ce utilizări ale IA sunt permise și ce utilizări sunt interzise.
* Pregătește exemple de instrucțiuni pentru IA care au dat rezultate bune și respectă practicile de securitate și regulile interne de programare. Dezvoltatorii le pot folosi ca punct de plecare.
* IA va fi probabil folosită în fiecare etapă de dezvoltare. Stabilește pentru fiecare etapă cum o poți folosi eficient și în siguranță.
* **Evită „vibe coding” pentru funcții complexe, programe esențiale pentru organizație sau aplicații pe care le vei folosi mult timp.**
* Introdu verificări și protecții tehnice împotriva folosirii unor sisteme de IA neaprobate de organizație (Shadow AI).
* Instruiește dezvoltatorii cu privire la regulile interne și la bunele practici pentru utilizarea sigură a IA în dezvoltarea software.

### Referințe

* [OWASP Cheat Sheet: Secure Code Review](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html)

### Tipuri de slăbiciuni asociate (CWE)
Nu există coduri CWE asociate.
