# A01:2025 Control defectuos al accesului ![](../assets/TOP_10_Icons_Final_Broken_Access_Control.png){: style="height:80px;width:80px" align="right"}

## Context

Controlul defectuos al accesului rămâne pe primul loc. În toate aplicațiile testate s-a găsit o formă a acestei probleme. Categoria are cele mai multe cazuri raportate și ocupă locul al doilea după numărul de vulnerabilități CVE asociate.

Printre exemple se numără dezvăluirea de informații sensibile unor persoane fără permisiune (CWE-200), divulgarea lor prin datele transmise (CWE-201), falsificarea cererilor trimise de server (SSRF, CWE-918) și falsificarea cererilor între site-uri (CSRF, CWE-352).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>40</td></tr>
  <tr><td>Incidență maximă</td><td>20,15%</td></tr>
  <tr><td>Incidență medie</td><td>3,74%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>42,93%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,04</td></tr>
  <tr><td>Impact mediu ponderat</td><td>3,84</td></tr>
  <tr><td>Total cazuri</td><td>1.839.701</td></tr>
  <tr><td>Total CVE</td><td>32.654</td></tr>
</table>

## Descriere

Controlul accesului stabilește ce are voie să facă fiecare utilizator. Când verificările dau greș, cineva poate vedea informații confidențiale, modifica sau șterge toate datele ori efectua operațiuni pentru care nu are drepturi.

Iată câteva probleme frecvente.

* Oricine poate folosi o funcție rezervată unui anumit rol sau anumitor utilizatori. Se încalcă astfel principiul privilegiului minim, potrivit căruia fiecare primește doar drepturile necesare.
* O persoană poate ocoli verificările schimbând adresa paginii, parametrii din URL, starea internă a aplicației, pagina HTML sau cererea trimisă către API.
* Oricine cunoaște identificatorul altui cont poate vedea sau modifica acel cont. Aceasta este o referință directă nesigură la un obiect.
* API-ul nu verifică drepturile pentru cererile POST, PUT și DELETE.
* Cineva poate acționa în numele unui utilizator fără să se autentifice. Un utilizator obișnuit poate obține drepturi suplimentare, de exemplu drepturi de administrator.
* Aplicația permite reutilizarea sau modificarea unui jeton de acces JSON Web Token (JWT), tratează greșit invalidarea lui sau acordă drepturi suplimentare pe baza unui cookie ori a unui câmp ascuns modificat.
* Regulile pentru accesul la resurse din alte origini (CORS) permit site-urilor neautorizate sau nesigure să acceseze API-ul.
* Simpla cunoaștere a adresei unei pagini permite accesul fără autentificare sau accesul unui utilizator obișnuit la o pagină de administrare.

## Cum poți preveni problema

Verifică permisiunile în cod de încredere care rulează pe server sau într-un API de tip serverless. Acolo, persoana care trimite cererea nu poate schimba verificarea ori datele pe care se bazează ea.

* Refuză accesul în lipsa unei permisiuni explicite. Exceptează doar resursele publice.
* Scrie regulile de acces o singură dată și refolosește-le în toată aplicația. Limitează folosirea CORS.
* La crearea, citirea, modificarea sau ștergerea unei înregistrări, verifică în modelul de date cui îi aparține și ce drepturi are utilizatorul asupra ei.
* Aplică limitele specifice activității în codul care descrie regulile domeniului.
* Dezactivează afișarea listei fișierelor de pe serverul web. Ține în afara directoarelor publice metadatele, inclusiv directorul `.git`, și copiile de siguranță.
* Înregistrează încercările de acces refuzate. Anunță administratorii când este cazul, de exemplu la refuzuri repetate.
* Limitează frecvența cererilor către API-uri și către componentele care le prelucrează, ca să reduci efectele atacurilor automate.
* La deconectare, invalidează pe server identificatorii sesiunilor păstrate acolo. Dacă serverul nu păstrează starea sesiunii, folosește jetoane JWT cu durată scurtă de viață. Pentru acces de durată, ia în calcul jetoane de reînnoire și respectă standardele OAuth pentru revocarea accesului.
* Folosește biblioteci sau modele consacrate care permit definirea simplă și explicită a regulilor de acces.

Dezvoltatorii și echipa de testare trebuie să verifice funcționarea regulilor de acces în testele unitare și de integrare.

## Exemple de atacuri

**Exemplul 1.** Aplicația folosește un parametru neverificat într-o interogare SQL care citește informații despre un cont.

```
pstmt.setString(1, request.getParameter("acct"));
ResultSet results = pstmt.executeQuery( );
```

Parametrul `acct` din browser poate conține orice număr de cont. Dacă aplicația nu verifică dreptul de acces, utilizatorul poate vedea contul altei persoane.

```
https://example.com/app/accountInfo?acct=notmyacct
```

**Exemplul 2.** Cineva încearcă să deschidă direct două pagini. A doua este rezervată administratorilor.

```
https://example.com/app/getappInfo
https://example.com/app/admin_getappInfo
```

Există o problemă dacă o persoană neautentificată poate deschide oricare dintre pagini sau dacă un utilizator obișnuit poate deschide pagina de administrare.

**Exemplul 3.** Aplicația verifică toate drepturile în browser. Codul JavaScript blochează accesul la `https://example.com/app/admin_getappInfo`, dar serverul acceptă aceeași cerere trimisă din linia de comandă.

```
$ curl https://example.com/app/admin_getappInfo
```

## Referințe

* [OWASP Proactive Controls: C1: Implement Access Control](https://top10proactive.owasp.org/archive/2024/the-top-10/c1-accesscontrol/)
* [OWASP Application Security Verification Standard: V8 Authorization](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md)
* [OWASP Testing Guide: Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/README)
* [OWASP Cheat Sheet: Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
* [PortSwigger: Exploiting CORS misconfiguration](https://portswigger.net/blog/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)
* [OAuth: Revoking Access](https://www.oauth.com/oauth2-servers/listing-authorizations/revoking-access/)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-22 – Acces în afara directorului permis prin manipularea căii fișierului (Path Traversal)](https://cwe.mitre.org/data/definitions/22.html)
* [CWE-23 – Ieșirea din directorul permis printr-o cale relativă](https://cwe.mitre.org/data/definitions/23.html)
* [CWE-36 – Ieșirea din directorul permis printr-o cale absolută](https://cwe.mitre.org/data/definitions/36.html)
* [CWE-59 – Urmărirea incorectă a legăturilor înainte de accesarea unui fișier](https://cwe.mitre.org/data/definitions/59.html)
* [CWE-61 – Urmărirea unei legături simbolice în UNIX](https://cwe.mitre.org/data/definitions/61.html)
* [CWE-65 – Folosirea unei legături fizice în Windows](https://cwe.mitre.org/data/definitions/65.html)
* [CWE-200 – Divulgarea informațiilor sensibile unei persoane neautorizate](https://cwe.mitre.org/data/definitions/200.html)
* [CWE-201 – Divulgarea informațiilor sensibile prin datele trimise](https://cwe.mitre.org/data/definitions/201.html)
* [CWE-219 – Fișier cu date sensibile păstrat în directorul public al serverului web](https://cwe.mitre.org/data/definitions/219.html)
* [CWE-276 – Permisiuni implicite incorecte](https://cwe.mitre.org/data/definitions/276.html)
* [CWE-281 – Păstrarea incorectă a permisiunilor](https://cwe.mitre.org/data/definitions/281.html)
* [CWE-282 – Gestionarea greșită a proprietarului resursei](https://cwe.mitre.org/data/definitions/282.html)
* [CWE-283 – Proprietarul resursei nu este verificat](https://cwe.mitre.org/data/definitions/283.html)
* [CWE-284 – Control incorect al accesului](https://cwe.mitre.org/data/definitions/284.html)
* [CWE-285 – Autorizare necorespunzătoare](https://cwe.mitre.org/data/definitions/285.html)
* [CWE-352 – Falsificarea cererilor între site-uri (CSRF)](https://cwe.mitre.org/data/definitions/352.html)
* [CWE-359 – Divulgarea datelor personale confidențiale unei persoane neautorizate](https://cwe.mitre.org/data/definitions/359.html)
* [CWE-377 – Fișier temporar nesigur](https://cwe.mitre.org/data/definitions/377.html)
* [CWE-379 – Fișier temporar creat într-un director cu permisiuni nesigure](https://cwe.mitre.org/data/definitions/379.html)
* [CWE-402 – Transferul unor resurse private în afara zonei protejate](https://cwe.mitre.org/data/definitions/402.html)
* [CWE-424 – Protecție insuficientă a unei căi alternative de acces](https://cwe.mitre.org/data/definitions/424.html)
* [CWE-425 – Acces direct prin introducerea adresei unei pagini protejate](https://cwe.mitre.org/data/definitions/425.html)
* [CWE-441 – Folosirea neintenționată a unui serviciu ca intermediar (confused deputy)](https://cwe.mitre.org/data/definitions/441.html)
* [CWE-497 – Expunerea informațiilor sensibile despre sistem într-o zonă neautorizată](https://cwe.mitre.org/data/definitions/497.html)
* [CWE-538 – Date sensibile într-un fișier sau director accesibil din exterior](https://cwe.mitre.org/data/definitions/538.html)
* [CWE-540 – Informații sensibile incluse în codul sursă](https://cwe.mitre.org/data/definitions/540.html)
* [CWE-548 – Expunerea informațiilor prin afișarea conținutului directoarelor](https://cwe.mitre.org/data/definitions/548.html)
* [CWE-552 – Fișiere sau directoare accesibile unor terți](https://cwe.mitre.org/data/definitions/552.html)
* [CWE-566 – Ocolirea autorizării printr-o cheie primară SQL controlată de utilizator](https://cwe.mitre.org/data/definitions/566.html)
* [CWE-601 – Redirecționare către un site nesigur (redirecționare deschisă)](https://cwe.mitre.org/data/definitions/601.html)
* [CWE-615 – Informații sensibile în comentariile din codul sursă](https://cwe.mitre.org/data/definitions/615.html)
* [CWE-639 – Ocolirea autorizării printr-o cheie controlată de utilizator](https://cwe.mitre.org/data/definitions/639.html)
* [CWE-668 – Expunerea unei resurse în zona greșită](https://cwe.mitre.org/data/definitions/668.html)
* [CWE-732 – Permisiuni greșite pentru o resursă esențială](https://cwe.mitre.org/data/definitions/732.html)
* [CWE-749 – Expunerea unei metode sau funcții periculoase](https://cwe.mitre.org/data/definitions/749.html)
* [CWE-862 – Lipsa verificării drepturilor de acces](https://cwe.mitre.org/data/definitions/862.html)
* [CWE-863 – Verificarea incorectă a drepturilor de acces](https://cwe.mitre.org/data/definitions/863.html)
* [CWE-918 – Falsificarea cererilor trimise de server (SSRF)](https://cwe.mitre.org/data/definitions/918.html)
* [CWE-922 – Stocarea nesigură a informațiilor sensibile](https://cwe.mitre.org/data/definitions/922.html)
* [CWE-1275 – Cookie sensibil cu atributul SameSite configurat greșit](https://cwe.mitre.org/data/definitions/1275.html)
