# A04:2025 Erori de criptografie ![](../assets/TOP_10_Icons_Final_Crypto_Failures.png){: style="height:80px;width:80px" align="right"}

## Context

Categoria coboară două poziții, până pe locul 4. Include lipsa protecției criptografice, folosirea unor metode prea slabe, divulgarea cheilor și alte erori similare.

Printre problemele frecvente se află folosirea unui algoritm criptografic nesigur sau riscant (CWE-327). Alte trei privesc generarea numerelor pseudoaleatoare. Rezultatele pot fi prea ușor de anticipat din cauza entropiei insuficiente (CWE-331), a unui algoritm previzibil (CWE-1241) sau a unui generator prea slab pentru uz criptografic (CWE-338).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>32</td></tr>
  <tr><td>Incidență maximă</td><td>13,77%</td></tr>
  <tr><td>Incidență medie</td><td>3,80%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>47,74%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,23</td></tr>
  <tr><td>Impact mediu ponderat</td><td>3,90</td></tr>
  <tr><td>Total cazuri</td><td>1.665.348</td></tr>
  <tr><td>Total CVE</td><td>2.185</td></tr>
</table>

## Descriere

Ca regulă generală, criptează toate datele în timpul transmiterii, la [nivelul de transport](https://en.wikipedia.org/wiki/Transport_layer) (nivelul 4 din [modelul OSI](https://en.wikipedia.org/wiki/OSI_model)). În trecut, viteza procesorului și gestionarea cheilor private și a certificatelor îngreunau acest lucru. Procesoarele moderne au instrucțiuni speciale care accelerează criptarea, de exemplu [pentru AES](https://en.wikipedia.org/wiki/AES_instruction_set). Servicii precum [Let's Encrypt](https://LetsEncrypt.org) simplifică administrarea certificatelor. Marii furnizori de servicii în cloud oferă și soluții integrate în platformele lor.

Stabilește ce date trebuie protejate când sunt stocate și care au nevoie de un strat suplimentar de criptare în timpul transmiterii, la [nivelul aplicației](https://en.wikipedia.org/wiki/Application_layer) (nivelul 7 din modelul OSI). Parolele, numerele de card, fișele medicale, datele personale și secretele comerciale au nevoie de protecție specială. Ține cont de cerințele aplicabile, cum ar fi Regulamentul general al UE privind protecția datelor (RGPD) și standardul de securitate pentru datele cardurilor de plată (PCI DSS).

Pentru aceste date, verifică următoarele aspecte.

* Setările implicite sau codul vechi folosesc algoritmi ori protocoale slabe sau depășite?
* Folosești chei implicite, slabe sau reutilizate? Gestionezi cheile în siguranță și le înlocuiești periodic?
* Au ajuns chei criptografice în depozitele de cod?
* Criptarea este obligatorie? Lipsesc antete HTTP sau directive de securitate pentru browser?
* Aplicația verifică certificatul primit de la server și întregul lanț de încredere?
* Vectorii de inițializare lipsesc, se repetă sau sunt generați incorect pentru modul de criptare ales? Folosești un mod nesigur, cum ar fi ECB? Ar trebui ca mecanismul de criptare să verifice și autenticitatea datelor?
* Folosești parole direct drept chei, fără o funcție de derivare a cheilor din parole?
* Generatorul de numere aleatoare este potrivit pentru criptografie? Are nevoie de o valoare inițială furnizată de programator? A înlocuit cineva inițializarea sigură oferită de bibliotecă cu o valoare previzibilă?
* Mai folosești funcții hash depășite precum MD5 sau SHA-1? Folosești funcții hash necriptografice acolo unde ai nevoie de protecție criptografică?
* Mesajele de eroare sau alte indicii indirecte dezvăluie informații despre operațiile criptografice, de exemplu despre validitatea umplerii blocurilor de date?
* Se poate ocoli protecția sau poate fi forțată folosirea unui algoritm mai slab?

Consultă capitolele ASVS despre criptografie (V11), comunicații sigure (V12) și protecția datelor (V14).

## Cum poți preveni problema

Începe cu măsurile de mai jos și consultă resursele de la final.

* Clasifică și etichetează datele pe care aplicația le prelucrează, le păstrează sau le transmite. Identifică datele sensibile în funcție de legi, reglementări și nevoile organizației.
* Păstrează cheile cele mai sensibile într-un modul hardware de securitate (HSM), local sau în cloud.
* Alege implementări de încredere ale algoritmilor criptografici.
* Păstrează date sensibile doar cât timp ai nevoie de ele. Șterge-le cât mai repede, înlocuiește-le cu identificatori conform PCI DSS sau păstrează doar partea necesară. Datele pe care nu le mai ai nu pot fi furate din sistem.
* Criptează toate datele sensibile stocate.
* Folosește algoritmi, protocoale și chei standard, actuale și sigure. Gestionează atent cheile.
* Pentru datele transmise folosește TLS 1.2 sau o versiune mai nouă. Alege suite criptografice care protejează sesiunile trecute chiar dacă o cheie pe termen lung este compromisă ulterior (forward secrecy). Elimină suportul pentru modul CBC și pregătește suportul pentru schimbul de chei rezistent la atacuri cuantice. Impune HTTPS prin HTTP Strict Transport Security (HSTS). Verifică setările cu un instrument dedicat.
* Dezactivează păstrarea temporară în cache a răspunsurilor cu date sensibile. Verifică rețeaua de distribuție a conținutului (CDN), serverul web și memoria cache a aplicației, de exemplu Redis.
* Aplică măsurile de protecție cerute de clasificarea datelor.
* Evită protocoalele necriptate precum FTP și conexiunile care se bazează pe trecerea opțională la criptare prin STARTTLS. Evită SMTP pentru date confidențiale.
* Pentru parole, folosește funcții hash adaptive cu o valoare aleatoare distinctă pentru fiecare parolă („salt”) și un cost de calcul reglabil. Exemplele includ Argon2, yescrypt, scrypt și PBKDF2-HMAC-SHA-512. Pentru sistemele vechi cu bcrypt, consultă [ghidul OWASP pentru stocarea parolelor](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
* Alege vectorul de inițializare (IV) după regulile modului de criptare. Uneori este necesar un generator de numere pseudoaleatoare sigur criptografic (CSPRNG). Dacă modul cere doar o valoare unică (nonce), aceasta nu trebuie neapărat să fie aleatoare. Nu refolosi același IV cu aceeași cheie.
* Folosește criptare autentificată, care permite și detectarea modificărilor datelor.
* Generează chei cu o sursă de numere aleatoare sigură criptografic și păstrează-le în memorie ca șiruri de octeți. Dacă pornești de la o parolă, folosește o funcție adecvată de derivare a cheilor.
* Evită inițializarea generatorului cu valori previzibile sau cu entropie redusă. Majoritatea API-urilor moderne inițializează singure generatorul în siguranță.
* Evită funcțiile, modurile de lucru și metodele de completare a blocurilor care au devenit depășite, inclusiv MD5, SHA-1, CBC și PKCS #1 v1.5.
* Cere specialiștilor să verifice dacă setările respectă cerințele de securitate, folosește instrumente dedicate sau combină cele două metode.
* Începe pregătirea pentru criptografia postcuantică (PQC). Consultă documentul ENISA din referințe. Obiectivul este ca sistemele cu risc ridicat să fie protejate până cel târziu la sfârșitul anului 2030.

## Exemple de atacuri

**Exemplul 1.** Un site nu impune TLS pe toate paginile sau acceptă o criptare slabă. Pe o rețea fără fir nesigură, un atacator poate interveni în comunicare, poate forța trecerea de la HTTPS la HTTP și poate intercepta fișierul cookie al sesiunii. Astfel poate prelua sesiunea unui utilizator autentificat și îi poate citi sau modifica datele private. O altă consecință posibilă este schimbarea datelor în tranzit, de exemplu a destinatarului unui transfer bancar.

**Exemplul 2.** O aplicație păstrează parolele sub formă de valori hash calculate cu o funcție simplă sau fără un salt distinct. O eroare la încărcarea fișierelor expune baza de date a parolelor. În lipsa saltului, valorile pot fi comparate cu tabele precalculate. Chiar și cu salt, funcțiile prea rapide permit verificarea multor variante de parolă cu ajutorul procesoarelor grafice.

## Referințe

* [OWASP Proactive Controls: C2: Use Cryptography to Protect Data](https://top10proactive.owasp.org/archive/2024/the-top-10/c2-crypto/)
* [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard) [V11](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md) [V12](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md) [V14](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)
* [OWASP Cheat Sheet: Transport Layer Protection](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)
* [OWASP Cheat Sheet: User Privacy Protection](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
* [OWASP Cheat Sheet: Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
* [OWASP Cheat Sheet: Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
* [OWASP Cheat Sheet: HSTS](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
* [OWASP Testing Guide: Testing for weak cryptography](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/README)
* [ENISA: A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
* [NIST Releases First 3 Finalized Post-Quantum Encryption Standards](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-261 – Codificare slabă a parolei](https://cwe.mitre.org/data/definitions/261.html)
* [CWE-296 – Verificarea incorectă a lanțului de încredere al certificatului](https://cwe.mitre.org/data/definitions/296.html)
* [CWE-319 – Transmiterea în clar a informațiilor sensibile](https://cwe.mitre.org/data/definitions/319.html)
* [CWE-320 – Erori de gestionare a cheilor (cod interzis pentru clasificare)](https://cwe.mitre.org/data/definitions/320.html)
* [CWE-321 – Cheie criptografică scrisă direct în cod](https://cwe.mitre.org/data/definitions/321.html)
* [CWE-322 – Schimb de chei fără autentificarea participanților](https://cwe.mitre.org/data/definitions/322.html)
* [CWE-323 – Reutilizarea aceleiași combinații de cheie și valoare unică (nonce) la criptare](https://cwe.mitre.org/data/definitions/323.html)
* [CWE-324 – Folosirea unei chei după expirare](https://cwe.mitre.org/data/definitions/324.html)
* [CWE-325 – Omiterea unui pas criptografic necesar](https://cwe.mitre.org/data/definitions/325.html)
* [CWE-326 – Criptare prea slabă](https://cwe.mitre.org/data/definitions/326.html)
* [CWE-327 – Folosirea unui algoritm criptografic compromis sau riscant](https://cwe.mitre.org/data/definitions/327.html)
* [CWE-328 – Funcție hash care permite recuperarea datelor inițiale](https://cwe.mitre.org/data/definitions/328.html)
* [CWE-329 – Lipsa unui vector de inițializare aleatoriu în modul CBC](https://cwe.mitre.org/data/definitions/329.html)
* [CWE-330 – Folosirea unor valori insuficient de aleatoare](https://cwe.mitre.org/data/definitions/330.html)
* [CWE-331 – Entropie insuficientă](https://cwe.mitre.org/data/definitions/331.html)
* [CWE-332 – Entropie insuficientă în generatorul de numere pseudoaleatoare](https://cwe.mitre.org/data/definitions/332.html)
* [CWE-334 – Prea puține valori aleatoare posibile](https://cwe.mitre.org/data/definitions/334.html)
* [CWE-335 – Inițializarea incorectă a generatorului de numere pseudoaleatoare](https://cwe.mitre.org/data/definitions/335.html)
* [CWE-336 – Refolosirea aceleiași valori inițiale în generatorul de numere pseudoaleatoare](https://cwe.mitre.org/data/definitions/336.html)
* [CWE-337 – Valoare inițială previzibilă în generatorul de numere pseudoaleatoare](https://cwe.mitre.org/data/definitions/337.html)
* [CWE-338 – Generator de numere pseudoaleatoare prea slab pentru criptografie](https://cwe.mitre.org/data/definitions/338.html)
* [CWE-340 – Generarea unor numere sau identificatori previzibili](https://cwe.mitre.org/data/definitions/340.html)
* [CWE-342 – Valoarea exactă poate fi anticipată din valorile anterioare](https://cwe.mitre.org/data/definitions/342.html)
* [CWE-347 – Verificarea incorectă a semnăturii criptografice](https://cwe.mitre.org/data/definitions/347.html)
* [CWE-523 – Transmiterea neprotejată a datelor de autentificare](https://cwe.mitre.org/data/definitions/523.html)
* [CWE-757 – Alegerea unui algoritm mai slab la negocierea conexiunii](https://cwe.mitre.org/data/definitions/757.html)
* [CWE-759 – Funcție hash fără o valoare suplimentară unică (salt)](https://cwe.mitre.org/data/definitions/759.html)
* [CWE-760 – Funcție hash cu o valoare suplimentară previzibilă (salt)](https://cwe.mitre.org/data/definitions/760.html)
* [CWE-780 – Folosirea RSA fără OAEP](https://cwe.mitre.org/data/definitions/780.html)
* [CWE-916 – Funcție hash pentru parole cu un cost de calcul prea mic](https://cwe.mitre.org/data/definitions/916.html)
* [CWE-1240 – Folosirea unei operații criptografice de bază cu o implementare riscantă](https://cwe.mitre.org/data/definitions/1240.html)
* [CWE-1241 – Algoritm previzibil într-un generator de numere aleatoare](https://cwe.mitre.org/data/definitions/1241.html)
