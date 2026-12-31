# A07:2025 Erori de autentificare ![](../assets/TOP_10_Icons_Final_Identification_and_Authentication_Failures.png){: style="height:80px;width:80px" align="right"}

## Context

Erorile de autentificare rămân pe locul 7, ca în 2021, chiar dacă soluțiile standard de autentificare au adus îmbunătățiri. Am ajustat denumirea ca să descrie mai bine cele 36 de tipuri de slăbiciuni din categorie.

Exemplele includ parole scrise direct în cod (CWE-259), acceptarea unui certificat care nu corespunde numelui serverului (CWE-297), verificarea incorectă a identității (CWE-287), impunerea unui identificator de sesiune cunoscut de altcineva (CWE-384) și alte date de autentificare incluse în cod (CWE-798).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>36</td></tr>
  <tr><td>Incidență maximă</td><td>15,80%</td></tr>
  <tr><td>Incidență medie</td><td>2,92%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>37,14%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,69</td></tr>
  <tr><td>Impact mediu ponderat</td><td>4,44</td></tr>
  <tr><td>Total cazuri</td><td>1.120.673</td></tr>
  <tr><td>Total CVE</td><td>7.147</td></tr>
</table>

## Descriere

O eroare de autentificare apare când sistemul acceptă o persoană sau un program drept utilizator legitim fără să îi verifice corect identitatea.

Următoarele situații indică posibile probleme.

* Aplicația permite încercarea automată a unor combinații de nume și parole furate de pe alte site-uri (credential stuffing), inclusiv a unor variante ușor modificate ale parolelor divulgate.
* Nu blochează rapid încercările repetate de ghicire a parolelor sau alte atacuri automate.
* Acceptă parole implicite, slabe sau foarte cunoscute, cum ar fi „Password1” ori contul „admin” cu parola „admin”.
* Permite înregistrarea cu date de autentificare despre care se știe deja că au fost compromise.
* Procedura pentru parole uitate se bazează pe metode nesigure, de exemplu pe răspunsuri la întrebări personale.
* Stochează parolele în clar, criptate reversibil sau sub formă de valori hash ușor de calculat. Vezi [A04:2025 – Erori de criptografie](A04_2025-Cryptographic_Failures.md).
* Autentificarea cu mai mulți factori (MFA) lipsește sau nu funcționează corect.
* Metoda alternativă oferită când MFA nu este disponibilă este prea slabă.
* Identificatorul sesiunii apare în URL, într-un câmp ascuns sau în alt loc nesigur accesibil aplicației client.
* Aplicația păstrează același identificator de sesiune după autentificare.
* La deconectare sau după o perioadă de inactivitate, sesiunile și jetoanele de autentificare rămân valide. Problema apare mai ales la autentificarea unică în mai multe servicii (SSO).
* Aplicația nu verifică pentru ce serviciu și ce operațiuni au fost emise datele de acces.

## Cum poți preveni problema

* Ori de câte ori este posibil, cere autentificare cu mai mulți factori. Astfel reduci riscul ca o parolă furată sau ghicită automat să permită accesul la cont.
* Permite și încurajează folosirea managerelor de parole. Acestea îi ajută pe utilizatori să aleagă parole mai bune.
* Nu livra și nu instala sisteme cu date de acces implicite, mai ales pentru administratori.
* Respinge parolele slabe. De exemplu, compară parolele noi sau schimbate cu o listă a celor mai slabe 10.000 de parole.
* La crearea unui cont sau schimbarea parolei, verifică dacă datele au apărut în scurgeri cunoscute. Un exemplu de resursă este [Have I Been Pwned](https://haveibeenpwned.com).
* Pentru lungimea, complexitatea și schimbarea parolelor, urmează [recomandările NIST 800-63B, secțiunea 5.1.1](https://pages.nist.gov/800-63-3/sp800-63b.html#:~:text=5.1.1%20Memorized%20Secrets) sau alte reguli moderne bazate pe dovezi.
* Nu obliga oamenii să schimbe periodic parolele fără motiv. Dacă suspectezi o compromitere, cere imediat resetarea parolelor afectate.
* La înregistrare, recuperarea contului și accesarea API-urilor, folosește mesaje care nu dezvăluie dacă un cont există. De exemplu, afișează „Numele de utilizator sau parola este incorectă” indiferent care dintre cele două este greșită.
* Limitează încercările nereușite sau mărește treptat timpul de așteptare. Ai grijă ca măsura să nu permită blocarea serviciului pentru utilizatorii legitimi. Înregistrează toate eșecurile și anunță administratorii când detectezi sau suspectezi un atac.
* Folosește pe server un mecanism integrat și sigur de gestionare a sesiunilor. După autentificare, generează un identificator nou, aleatoriu și greu de ghicit. Păstrează-l într-un cookie securizat și evită includerea lui în URL. Invalidează-l la deconectare, după o perioadă de inactivitate și la atingerea duratei maxime a sesiunii.
* Pe cât posibil, alege o soluție consacrată, bine protejată și testată pentru autentificare, identitate și sesiuni. Ia în calcul achiziționarea unui astfel de sistem pentru a transfera o parte din risc.
* Verifică destinația și utilizarea permisă a datelor de acces. Pentru jetoanele JWT, verifică destinatarul (`aud`), emitentul (`iss`) și operațiunile permise.

## Exemple de atacuri

**Exemplul 1.** Atacatorii încearcă automat combinații de nume și parole provenite din scurgeri de date. Unii încearcă și mici modificări previzibile, cum ar fi schimbarea anului sau a numărului de la sfârșitul parolei. Aceste variante pot avea mai mult succes decât parolele originale. Fără protecție împotriva încercărilor automate, aplicația poate confirma care date sunt încă valabile și poate permite accesul unor persoane neautorizate.

**Exemplul 2.** Multe atacuri reușesc fiindcă parola este singura dovadă de identitate. Cerințele rigide de complexitate și schimbarea frecventă pot încuraja parole slabe sau refolosite. În acord cu recomandările NIST 800-63, renunță la aceste practici și cere MFA pentru toate sistemele importante.

**Exemplul 3.** O persoană folosește un calculator public, închide fila browserului și pleacă fără să se deconecteze. Dacă sesiunea nu expiră corect, următoarea persoană poate intra în cont.

O problemă asemănătoare apare când autentificarea unică (SSO) deschide simultan serviciile de e-mail, documente și mesagerie, dar deconectarea unică (SLO) închide doar serviciul curent. Cine folosește apoi browserul poate accesa celelalte conturi. Chiar și la birou, un coleg poate avea temporar acces la o aplicație sensibilă pe un calculator lăsat deblocat.

## Referințe

* [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

* [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/stable-en/01-introduction/05-introduction)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-258 – Parolă goală în fișierul de configurare](https://cwe.mitre.org/data/definitions/258.html)
* [CWE-259 – Parolă scrisă direct în cod](https://cwe.mitre.org/data/definitions/259.html)
* [CWE-287 – Autentificare incorectă](https://cwe.mitre.org/data/definitions/287.html)
* [CWE-288 – Ocolirea autentificării prin altă cale sau alt canal](https://cwe.mitre.org/data/definitions/288.html)
* [CWE-289 – Ocolirea autentificării folosind un nume alternativ](https://cwe.mitre.org/data/definitions/289.html)
* [CWE-290 – Ocolirea autentificării prin falsificarea identității](https://cwe.mitre.org/data/definitions/290.html)
* [CWE-291 – Autentificare bazată pe adresa IP](https://cwe.mitre.org/data/definitions/291.html)
* [CWE-293 – Autentificare bazată pe câmpul Referer](https://cwe.mitre.org/data/definitions/293.html)
* [CWE-294 – Ocolirea autentificării prin capturarea și retrimiterea mesajelor](https://cwe.mitre.org/data/definitions/294.html)
* [CWE-295 – Validarea incorectă a certificatului](https://cwe.mitre.org/data/definitions/295.html)
* [CWE-297 – Acceptarea unui certificat care nu corespunde numelui serverului](https://cwe.mitre.org/data/definitions/297.html)
* [CWE-298 – Verificarea incorectă a expirării certificatului](https://cwe.mitre.org/data/definitions/298.html)
* [CWE-299 – Verificarea incorectă a revocării certificatului](https://cwe.mitre.org/data/definitions/299.html)
* [CWE-300 – Canal de comunicație accesibil unui terț](https://cwe.mitre.org/data/definitions/300.html)
* [CWE-302 – Ocolirea autentificării prin date considerate în mod greșit imposibil de modificat](https://cwe.mitre.org/data/definitions/302.html)
* [CWE-303 – Implementarea incorectă a algoritmului de autentificare](https://cwe.mitre.org/data/definitions/303.html)
* [CWE-304 – Omiterea unui pas esențial din autentificare](https://cwe.mitre.org/data/definitions/304.html)
* [CWE-305 – Ocolirea autentificării din cauza altei slăbiciuni](https://cwe.mitre.org/data/definitions/305.html)
* [CWE-306 – Lipsa autentificării pentru o funcție esențială](https://cwe.mitre.org/data/definitions/306.html)
* [CWE-307 – Limitarea insuficientă a încercărilor repetate de autentificare](https://cwe.mitre.org/data/definitions/307.html)
* [CWE-308 – Autentificare cu un singur factor](https://cwe.mitre.org/data/definitions/308.html)
* [CWE-309 – Folosirea parolei ca metodă principală de autentificare](https://cwe.mitre.org/data/definitions/309.html)
* [CWE-346 – Eroare la verificarea originii](https://cwe.mitre.org/data/definitions/346.html)
* [CWE-350 – Folosirea unei căutări DNS inverse pentru o decizie critică de securitate](https://cwe.mitre.org/data/definitions/350.html)
* [CWE-384 – Impunerea unui identificator de sesiune cunoscut de atacator](https://cwe.mitre.org/data/definitions/384.html)
* [CWE-521 – Cerințe prea slabe pentru parole](https://cwe.mitre.org/data/definitions/521.html)
* [CWE-613 – Expirarea incorectă a sesiunii](https://cwe.mitre.org/data/definitions/613.html)
* [CWE-620 – Schimbarea parolei fără verificare](https://cwe.mitre.org/data/definitions/620.html)
* [CWE-640 – Procedură slabă de recuperare a unei parole uitate](https://cwe.mitre.org/data/definitions/640.html)
* [CWE-798 – Date de autentificare scrise direct în cod](https://cwe.mitre.org/data/definitions/798.html)
* [CWE-940 – Verificarea incorectă a sursei unui canal de comunicație](https://cwe.mitre.org/data/definitions/940.html)
* [CWE-941 – Destinație greșită pentru un canal de comunicație](https://cwe.mitre.org/data/definitions/941.html)
* [CWE-1390 – Autentificare slabă](https://cwe.mitre.org/data/definitions/1390.html)
* [CWE-1391 – Date de autentificare slabe](https://cwe.mitre.org/data/definitions/1391.html)
* [CWE-1392 – Folosirea datelor de autentificare implicite](https://cwe.mitre.org/data/definitions/1392.html)
* [CWE-1393 – Folosirea parolei implicite](https://cwe.mitre.org/data/definitions/1393.html)
