# A05:2025 Injecție ![](../assets/TOP_10_Icons_Final_Injection.png){: style="height:80px;width:80px" align="right"}

## Context

Injecția coboară de pe locul 3 pe 5. Rămâne între A04:2025 – Erori de criptografie și A06:2025 – Proiectare nesigură. Toate aplicațiile au fost testate pentru cel puțin o formă de injecție. Cele 37 de tipuri de slăbiciuni din această categorie au cel mai mare număr de vulnerabilități CVE asociate.

Peste 30.000 de înregistrări CVE privesc injectarea de scripturi în pagini web (XSS), o problemă frecventă, de obicei cu impact mic. Peste 14.000 privesc injecția SQL, mai rară, dar cu impact mare. Numărul mare de cazuri XSS asociate cu CWE-79, tratarea incorectă a datelor la generarea paginilor web, reduce impactul mediu ponderat al categoriei.

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>37</td></tr>
  <tr><td>Incidență maximă</td><td>13,77%</td></tr>
  <tr><td>Incidență medie</td><td>3,08%</td></tr>
  <tr><td>Acoperire maximă</td><td>100,00%</td></tr>
  <tr><td>Acoperire medie</td><td>42,93%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,15</td></tr>
  <tr><td>Impact mediu ponderat</td><td>4,32</td></tr>
  <tr><td>Total cazuri</td><td>1.404.249</td></tr>
  <tr><td>Total CVE</td><td>62.445</td></tr>
</table>

## Descriere

Injecția apare când o aplicație trimite date primite de la utilizator unui program care le interpretează parțial drept comenzi. Acest program poate fi browserul, sistemul de baze de date sau interpretorul de comenzi.

Aplicația poate fi vulnerabilă în următoarele situații.

* Acceptă date de la utilizator fără să le verifice, să le filtreze sau să elimine conținutul periculos.
* Trimite direct interpretorului interogări dinamice sau apeluri fără parametri separați și fără să trateze caracterele speciale conform regulilor acelui context.
* Folosește date neverificate în criteriile de căutare ale unui instrument care leagă obiectele din cod de tabelele bazei de date (ORM). Căutarea poate întoarce și înregistrări confidențiale.
* Folosește direct date nesigure sau le lipește de textul unei comenzi, interogări SQL sau proceduri stocate. Datele pot schimba structura instrucțiunii.

Problema apare în interogări SQL, NoSQL, ORM și LDAP, în comenzi ale sistemului de operare și în expresii EL sau OGNL. Principiul este același pentru toate interpretoarele.

Pentru a găsi problemele, combină examinarea codului cu teste automate. Include teste cu date neașteptate (fuzzing). Verifică toți parametrii, antetele, adresele URL, cookie-urile și datele JSON, SOAP și XML. În procesul de integrare și livrare continuă (CI/CD), analiza statică (SAST), testarea dinamică (DAST) și testarea interactivă (IAST) te pot ajuta să depistezi erorile înainte de lansare.

O problemă înrudită apare frecvent la modelele lingvistice mari (LLM). Vezi [OWASP Top 10 pentru LLM](https://genai.owasp.org/llm-top-10/), în special [LLM01:2025 – Injectarea de instrucțiuni în cererile către model](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

## Cum poți preveni problema

**Ține datele separate de comenzi și de interogări.** Alege un API sigur care evită interpretorul sau permite transmiterea separată a parametrilor. Poți folosi și un instrument ORM.

Chiar și o procedură stocată cu parametri poate permite injecția SQL dacă în interior codul PL/SQL sau T-SQL lipește datele de textul interogării ori execută date nesigure prin `EXECUTE IMMEDIATE` sau `exec()`.

Când nu poți separa datele de comenzi, poți reduce riscul în două moduri.

* Stabilește pe server ce valori sunt permise și acceptă-le numai pe acelea. Măsura are limite. De exemplu, câmpurile de text și API-urile pentru aplicații mobile trebuie adesea să accepte caractere speciale.
* Pentru interogările care rămân dinamice, folosește regulile specifice interpretorului pentru ca acesta să trateze caracterele speciale ca text.

**Atenție!** Numele tabelelor și ale coloanelor SQL nu pot fi protejate în același fel ca valorile. Este riscant să lași utilizatorii să aleagă liber aceste nume, o problemă frecventă în aplicațiile de generare a rapoartelor.

Analiza și tratarea caracterelor speciale din texte complexe sunt predispuse la erori. Chiar și o schimbare mică în sistem poate face ca aceste măsuri să nu mai funcționeze.

## Exemple de atacuri

**Exemplul 1.** Aplicația construiește o interogare SQL lipind textul primit de la utilizator de restul instrucțiunii.

```
String query = "SELECT * FROM accounts WHERE custID='" + request.getParameter("id") + "'";
```

În exemplul următor, parametrul `id` din browser are valoarea `' OR '1'='1`.

```
http://example.com/app/accountView?id=' OR '1'='1
```

Condiția se schimbă, iar interogarea întoarce toate înregistrările din tabelul de conturi. În cazuri mai grave, datele pot fi modificate sau șterse și pot fi apelate proceduri stocate.

**Exemplul 2.** Folosirea unui cadru de dezvoltare nu garantează siguranța interogărilor. Iată un exemplu în Hibernate Query Language (HQL).

```
Query HQLQuery = session.createQuery("FROM accounts WHERE custID='" + request.getParameter("id") + "'");
```

Valoarea `' OR custID IS NOT NULL OR custID='` anulează efectul filtrului și face vizibile toate conturile. HQL are mai puține funcții periculoase decât SQL, dar inserarea directă a datelor în textul interogării poate permite în continuare accesul neautorizat.

**Exemplul 3.** Aplicația introduce datele utilizatorului direct într-o comandă a sistemului de operare.

```
String cmd = "nslookup " + request.getParameter("domain");
Runtime.getRuntime().exec(cmd);
```

Dacă un interpretor de comenzi procesează textul `example.com; cat /etc/passwd`, poate interpreta partea de după separator ca pe o comandă suplimentară. În Java, apelul `Runtime.exec` din exemplu nu pornește automat un astfel de interpretor. Efectul depinde de modul în care este executată comanda.

## Referințe

* [OWASP Proactive Controls: Secure Database Access](https://owasp.org/www-project-proactive-controls/v3/en/c3-secure-database)
* [OWASP ASVS: V5 Input Validation and Encoding](https://owasp.org/www-project-application-security-verification-standard)
* [OWASP Testing Guide: SQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection) [Command Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection), and [ORM Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.7-Testing_for_ORM_Injection)
* [OWASP Cheat Sheet: Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
* [OWASP Cheat Sheet: SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
* [OWASP Cheat Sheet: Injection Prevention in Java](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet_in_Java.html)
* [OWASP Cheat Sheet: Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
* [OWASP Automated Threats to Web Applications – OAT-014](https://owasp.org/www-project-automated-threats-to-web-applications/)
* [PortSwigger: Server-side template injection](https://portswigger.net/kb/issues/00101080_serversidetemplateinjection)
* [Awesome Fuzzing: a list of fuzzing resources](https://github.com/secfigo/Awesome-Fuzzing)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-20 – Validarea incorectă a datelor primite](https://cwe.mitre.org/data/definitions/20.html)
* [CWE-74 – Caractere speciale tratate greșit în datele trimise altei componente (injecție)](https://cwe.mitre.org/data/definitions/74.html)
* [CWE-76 – Tratarea incorectă a elementelor speciale echivalente](https://cwe.mitre.org/data/definitions/76.html)
* [CWE-77 – Injectarea de comenzi prin caractere speciale](https://cwe.mitre.org/data/definitions/77.html)
* [CWE-78 – Injectarea de comenzi ale sistemului de operare](https://cwe.mitre.org/data/definitions/78.html)
* [CWE-79 – Tratarea incorectă a datelor la generarea paginilor web (XSS)](https://cwe.mitre.org/data/definitions/79.html)
* [CWE-80 – Tratarea incorectă a etichetelor HTML care permit scripturi (XSS de bază)](https://cwe.mitre.org/data/definitions/80.html)
* [CWE-83 – Scripturi nefiltrate în atributele unei pagini web](https://cwe.mitre.org/data/definitions/83.html)
* [CWE-86 – Tratarea incorectă a caracterelor nevalide în identificatorii din paginile web](https://cwe.mitre.org/data/definitions/86.html)
* [CWE-88 – Injectarea de argumente prin separatori în comenzi](https://cwe.mitre.org/data/definitions/88.html)
* [CWE-89 – Injecție SQL](https://cwe.mitre.org/data/definitions/89.html)
* [CWE-90 – Injecție LDAP](https://cwe.mitre.org/data/definitions/90.html)
* [CWE-91 – Injecție XML, numită și injecție XPath oarbă](https://cwe.mitre.org/data/definitions/91.html)
* [CWE-93 – Injectarea secvențelor de sfârșit de linie CRLF](https://cwe.mitre.org/data/definitions/93.html)
* [CWE-94 – Control insuficient asupra generării codului (injecție de cod)](https://cwe.mitre.org/data/definitions/94.html)
* [CWE-95 – Injectarea de instrucțiuni în cod evaluat dinamic (eval)](https://cwe.mitre.org/data/definitions/95.html)
* [CWE-96 – Injectarea de instrucțiuni în cod salvat static](https://cwe.mitre.org/data/definitions/96.html)
* [CWE-97 – Tratarea incorectă a directivelor de includere pe server (SSI) într-o pagină web](https://cwe.mitre.org/data/definitions/97.html)
* [CWE-98 – Control insuficient asupra numelor de fișiere incluse prin include sau require în PHP](https://cwe.mitre.org/data/definitions/98.html)
* [CWE-99 – Control insuficient asupra identificatorilor de resurse](https://cwe.mitre.org/data/definitions/99.html)
* [CWE-103 – Definirea incompletă a metodei validate() în Struts](https://cwe.mitre.org/data/definitions/103.html)
* [CWE-104 – Clasa formularului Struts nu extinde clasa de validare](https://cwe.mitre.org/data/definitions/104.html)
* [CWE-112 – Lipsa validării XML](https://cwe.mitre.org/data/definitions/112.html)
* [CWE-113 – Secvențe CRLF netratate în antetele HTTP (divizarea răspunsului HTTP)](https://cwe.mitre.org/data/definitions/113.html)
* [CWE-114 – Controlul proceselor](https://cwe.mitre.org/data/definitions/114.html)
* [CWE-115 – Interpretarea greșită a rezultatului](https://cwe.mitre.org/data/definitions/115.html)
* [CWE-116 – Codificarea sau tratarea incorectă a caracterelor speciale la ieșire](https://cwe.mitre.org/data/definitions/116.html)
* [CWE-129 – Verificarea incorectă a indicelui unui element dintr-un tablou](https://cwe.mitre.org/data/definitions/129.html)
* [CWE-159 – Tratarea incorectă a elementelor speciale folosite greșit](https://cwe.mitre.org/data/definitions/159.html)
* [CWE-470 – Alegerea claselor sau a codului pe baza datelor controlate din exterior (reflecție nesigură)](https://cwe.mitre.org/data/definitions/470.html)
* [CWE-493 – Variabilă publică esențială fără modificatorul final](https://cwe.mitre.org/data/definitions/493.html)
* [CWE-500 – Câmp public static fără modificatorul final](https://cwe.mitre.org/data/definitions/500.html)
* [CWE-564 – Injecție SQL în Hibernate](https://cwe.mitre.org/data/definitions/564.html)
* [CWE-610 – Referință controlată din exterior către o resursă din altă zonă](https://cwe.mitre.org/data/definitions/610.html)
* [CWE-643 – Injectarea de date în expresii XPath](https://cwe.mitre.org/data/definitions/643.html)
* [CWE-644 – Tratarea greșită a sintaxei de script în antetele HTTP](https://cwe.mitre.org/data/definitions/644.html)
* [CWE-917 – Injecție în instrucțiunile unui limbaj de expresii (EL)](https://cwe.mitre.org/data/definitions/917.html)
