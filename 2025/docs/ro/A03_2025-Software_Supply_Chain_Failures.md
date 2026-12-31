# A03:2025 Probleme în lanțul de aprovizionare cu software ![](../assets/TOP_10_Icons_Final_Vulnerable_Outdated_Components.png){: style="height:80px;width:80px" align="right"}

## Context

Exact 50% dintre participanții la sondajul comunității au pus acest risc pe primul loc. În 2013 a apărut ca „A9 – Folosirea componentelor cu vulnerabilități cunoscute”. Acum acoperă problemele din întregul lanț de aprovizionare cu software.

Aceste probleme sunt greu de identificat. Doar 11 vulnerabilități CVE au codurile CWE corespunzătoare. Totuși, în datele primite pentru aplicațiile verificate, categoria are cea mai mare incidență medie, de 5,19%.

Exemplele includ folosirea unei funcții învechite (CWE-477), a unei componente externe pe care nimeni nu o mai întreține (CWE-1104), a uneia care nu poate fi actualizată (CWE-1329) sau a unei componente externe vulnerabile (CWE-1395).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>6</td></tr>
  <tr><td>Incidență maximă</td><td>9,56%</td></tr>
  <tr><td>Incidență medie</td><td>5,72%</td></tr>
  <tr><td>Acoperire maximă</td><td>65,42%</td></tr>
  <tr><td>Acoperire medie</td><td>27,47%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>8,17</td></tr>
  <tr><td>Impact mediu ponderat</td><td>5,23</td></tr>
  <tr><td>Total cazuri</td><td>215.248</td></tr>
  <tr><td>Total CVE</td><td>11</td></tr>
</table>

## Descriere

Lanțul de aprovizionare cu software cuprinde tot ce folosești pentru a crea, distribui și actualiza programe. O eroare sau o intervenție rău intenționată la oricare dintre acești pași poate compromite produsul. Deseori problema pornește de la cod, instrumente sau alte componente furnizate de terți.

Riscul este mare în următoarele situații.

* Nu urmărești versiunile tuturor componentelor de pe client și de pe server. Contează și dependențele indirecte, adică bibliotecile pe care le folosesc la rândul lor componentele tale.
* Folosești programe vulnerabile, învechite sau fără suport. Verifică sistemul de operare, serverele web și de aplicații, sistemul de gestiune a bazelor de date, aplicațiile, API-urile, mediile de execuție și bibliotecile.
* Nu verifici periodic vulnerabilitățile și nu urmărești buletinele de securitate ale componentelor folosite.
* Nu documentezi toate verigile lanțului și schimbările lor. Include mediile de dezvoltare (IDE), extensiile și actualizările lor, depozitele de cod, imaginile, bibliotecile, mediile izolate și modul în care se creează și se păstrează pachetele rezultate.
* Nu protejezi fiecare verigă, în special prin controlul accesului și acordarea strict a drepturilor necesare.
* O singură persoană poate scrie cod și îl poate trimite în producție fără verificarea unui coleg.
* Componente din surse nesigure pot ajunge în producție sau pot influența sistemele de producție.
* Amâni corecțiile platformei, ale cadrelor de dezvoltare sau ale dependențelor fără să ții cont de risc. Dacă instalezi corecții numai lunar sau trimestrial, poți lăsa sistemul expus zile sau luni întregi.
* Dezvoltatorii nu testează compatibilitatea bibliotecilor după actualizări, schimbări de versiune sau corecții.
* Unele componente au [setări de securitate greșite (A02:2025)](A02_2025-Security_Misconfiguration.md).
* Procesul automat de integrare și livrare continuă (CI/CD) este mai slab protejat decât sistemele pe care le produce și le instalează. Riscul crește odată cu complexitatea procesului.

## Cum poți preveni problema

### Gestionează actualizările și corecțiile

* Generează și întreține la nivelul întregii organizații inventarul componentelor software (SBOM).
* Urmărește toate dependențele, inclusiv cele indirecte, până la ultimul nivel.
* Elimină dependențele, funcțiile, componentele, fișierele și documentația inutile pentru a reduce posibilitățile de atac.
* Ține permanent la zi inventarul versiunilor de pe client și server, inclusiv bibliotecile, cadrele de dezvoltare și dependențele lor. Poți folosi OWASP Dependency Track, OWASP Dependency Check sau retire.js.
* Urmărește bazele CVE, National Vulnerability Database (NVD) și [Open Source Vulnerabilities (OSV)](https://osv.dev/). Automatizează verificările cu instrumente de analiză a componentelor, a lanțului de aprovizionare sau a inventarului SBOM. Abonează-te la alerte pentru componentele tale.
* Descarcă pachete doar din surse oficiale de încredere, prin conexiuni sigure. Preferă pachetele semnate, pentru a reduce riscul unor modificări rău intenționate. Vezi [A08:2025 – Probleme de integritate a software-ului sau a datelor](A08_2025-Software_or_Data_Integrity_Failures.md).
* Alege cu grijă versiunea fiecărei dependențe și schimb-o când este necesar.
* Identifică bibliotecile și componentele abandonate sau pentru care versiunile vechi nu mai primesc corecții de securitate. Dacă nu le poți corecta, încearcă să le înlocuiești. Dacă nici asta nu este posibil, ia în calcul o protecție externă temporară („corecție virtuală”) care să urmărească, să detecteze sau să blocheze exploatarea problemei.
* Actualizează periodic sistemele CI/CD, mediile de dezvoltare și celelalte instrumente.
* Instalează actualizările în etape. Începe cu un grup mic de sisteme, ca să limitezi efectele unei eventuale compromiteri a furnizorului.

### Urmărește schimbările

Ține evidența modificărilor aduse următoarelor elemente.

* Configurația CI/CD, inclusiv toate instrumentele și etapele automate de construire a produsului
* Depozitele de cod și mediile izolate de testare
* Mediile de dezvoltare ale programatorilor
* Instrumentele pentru inventarul SBOM și fișierele generate
* Sistemele de jurnalizare și jurnalele propriu-zise
* Integrările cu terți, inclusiv aplicațiile oferite ca serviciu (SaaS)
* Depozitele de pachete rezultate și registrele de imagini pentru containere

### Protejează fiecare sistem

Activează autentificarea cu mai mulți factori (MFA) și restrânge drepturile în sistemul de gestionare a identităților și a accesului (IAM).

* **Depozitul de cod.** Nu salva secrete în el. Protejează ramurile și fă copii de siguranță.
* **Calculatoarele dezvoltatorilor.** Instalează regulat corecții, activează MFA și monitorizează activitatea.
* **Serverul de compilare și sistemele CI/CD.** Separă responsabilitățile, controlează accesul și semnează pachetele rezultate. Limitează fiecare secret la mediul său. Păstrează jurnale în care orice modificare lasă urme.
* **Pachetele rezultate.** Verifică proveniența, semnătura și marca temporală. Împiedică modificarea pachetului după creare. Folosește același pachet verificat în fiecare mediu, fără să îl reconstruiești.
* **Infrastructura definită prin cod.** Folosește controlul versiunilor și cere verificarea modificărilor înainte de integrare, ca pentru orice alt cod.

Pe toată durata de viață a aplicațiilor, urmărește actualizările și modificările de configurare, stabilește priorități și aplică schimbările necesare.

## Exemple de atacuri

**Exemplul 1.** Un furnizor de încredere este compromis. Când instalezi actualizarea furnizorului, programul rău intenționat ajunge și în sistemele tale. [Atacul asupra SolarWinds](https://www.npr.org/2021/04/16/985439655/a-worst-nightmare-cyberattack-the-untold-story-of-the-solarwinds-hack), început în 2019, a afectat aproximativ 18.000 de organizații.

**Exemplul 2.** Programul unui furnizor compromis se comportă anormal doar în anumite condiții. În 2025, [un atac asupra lanțului de aprovizionare al unui portofel digital](https://www.sygnia.co/blog/sygnia-investigation-bybit-hack/) a dus la furtul a 1,5 miliarde de dolari de la Bybit. Codul se activa doar când era folosit portofelul vizat.

**Exemplul 3.** În 2025, [Shai-Hulud](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) a fost primul vierme informatic care a reușit să se răspândească singur prin npm. Versiuni modificate ale unor pachete populare trimiteau date sensibile în depozite publice GitHub după instalare. Programul folosea jetoanele npm găsite pe calculatoarele afectate pentru a publica alte pachete compromise. Până la intervenția npm, peste 500 de versiuni de pachete fuseseră afectate. Viteza și amploarea atacului au arătat că dezvoltatorii înșiși sunt ținte importante.

**Exemplul 4.** O componentă are de obicei aceleași drepturi ca aplicația. Atât o greșeală de programare, cât și o cale de acces ascunsă intenționat pot avea urmări grave.

* CVE-2017-5638 din Struts 2 a permis rularea de la distanță a codului pe server și a fost asociată cu incidente grave.
* CVE-2021-44228 („Log4Shell”) din Apache Log4j permitea executarea de cod de la distanță înainte să existe o corecție. A fost folosită în campanii de șantaj informatic, de minare neautorizată de criptomonede și în alte atacuri.

## Referințe

* [OWASP Application Security Verification Standard: V15 Secure Coding and Architecture](https://owasp.org/www-project-application-security-verification-standard/)
* [OWASP Cheat Sheet Series: Dependency Graph SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html)
* [OWASP Cheat Sheet Series: Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)
* [OWASP Dependency-Track](https://owasp.org/www-project-dependency-track/)
* [OWASP CycloneDX](https://owasp.org/www-project-cyclonedx/)
* [OWASP Application Security Verification Standard: V1 Architecture, design and threat modelling](https://owasp-aasvs.readthedocs.io/en/latest/v1.html)
* [OWASP Dependency Check (for Java and .NET libraries)](https://owasp.org/www-project-dependency-check/)
* OWASP Testing Guide - Map Application Architecture (OTG-INFO-010)
* [OWASP Virtual Patching Best Practices](https://owasp.org/www-community/Virtual_Patching_Best_Practices)
* [The Unfortunate Reality of Insecure Libraries](https://www.scribd.com/document/105692739/JeffWilliamsPreso-Sm)
* [MITRE Common Vulnerabilities and Exposures (CVE) search](https://www.cve.org)
* [National Vulnerability Database (NVD)](https://nvd.nist.gov)
* [Retire.js for detecting known vulnerable JavaScript libraries](https://retirejs.github.io/retire.js/)
* [GitHub Advisory Database](https://github.com/advisories)
* Ruby Libraries Security Advisory Database and Tools
* [SAFECode Software Integrity Controls (PDF)](https://safecode.org/publication/SAFECode_Software_Integrity_Controls0610.pdf)
* [Glassworm supply chain attack](https://thehackernews.com/2025/10/self-spreading-glassworm-infects-vs.html)
* [PhantomRaven supply chain attack campaign](https://thehackernews.com/2025/10/phantomraven-malware-found-in-126-npm.html)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-477 – Folosirea unei funcții învechite](https://cwe.mitre.org/data/definitions/477.html)
* [CWE-1035 – OWASP Top 10 A9 din 2017 – Folosirea componentelor cu vulnerabilități cunoscute](https://cwe.mitre.org/data/definitions/1035.html)
* [CWE-1104 – Folosirea componentelor externe care nu mai sunt întreținute](https://cwe.mitre.org/data/definitions/1104.html)
* [CWE-1329 – Dependență de o componentă care nu poate fi actualizată](https://cwe.mitre.org/data/definitions/1329.html)
* [CWE-1357 – Dependență de o componentă în care nu se poate avea suficientă încredere](https://cwe.mitre.org/data/definitions/1357.html)
* [CWE-1395 – Dependență de o componentă externă vulnerabilă](https://cwe.mitre.org/data/definitions/1395.html)
