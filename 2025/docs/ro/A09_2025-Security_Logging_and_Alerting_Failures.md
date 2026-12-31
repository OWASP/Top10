# A09:2025 Probleme cu jurnalele și alertele de securitate ![](../assets/TOP_10_Icons_Final_Security_Logging_and_Monitoring_Failures.png){: style="height:80px;width:80px" align="right"}

## Context

Categoria rămâne pe locul 9. Am schimbat ușor denumirea pentru a sublinia rolul alertelor. Când jurnalul arată că s-a întâmplat ceva important, cineva trebuie să afle și să intervină.

Este foarte greu să testezi dacă un sistem înregistrează evenimentele potrivite și trimite alerte utile. Datele CVE și CVSS surprind doar o mică parte din probleme, cu numai 723 de înregistrări CVE. Comunitatea a votat pentru a treia oară includerea categoriei în Top 10. Aceste probleme pot afecta grav detectarea, semnalarea și investigarea incidentelor.

Exemplele includ tratarea greșită a caracterelor speciale la scrierea în jurnal (CWE-117), înregistrarea datelor sensibile (CWE-532) și înregistrarea prea puținor informații (CWE-778).

## Date statistice

<table>
  <tr><th>Indicator</th><th>Valoare</th></tr>
  <tr><td>Coduri CWE asociate</td><td>5</td></tr>
  <tr><td>Incidență maximă</td><td>11,33%</td></tr>
  <tr><td>Incidență medie</td><td>3,91%</td></tr>
  <tr><td>Acoperire maximă</td><td>85,96%</td></tr>
  <tr><td>Acoperire medie</td><td>46,48%</td></tr>
  <tr><td>Ușurința exploatării, medie ponderată</td><td>7,19</td></tr>
  <tr><td>Impact mediu ponderat</td><td>2,65</td></tr>
  <tr><td>Total cazuri</td><td>260.288</td></tr>
  <tr><td>Total CVE</td><td>723</td></tr>
</table>

## Descriere

Jurnalul păstrează o evidență a ceea ce se întâmplă în aplicație. Monitorizarea ajută la detectarea atacurilor, iar alertele permit o intervenție rapidă. Verifică dacă întâlnești vreuna dintre problemele de mai jos.

* Evenimentele care trebuie să poată fi verificate ulterior lipsesc sau se înregistrează doar uneori. De exemplu, apar autentificările reușite, dar lipsesc încercările eșuate sau tranzacțiile de valoare mare.
* Avertismentele și erorile nu lasă urme în jurnal sau mesajele sunt incomplete ori neclare.
* Cineva poate modifica jurnalele fără ca schimbările să fie detectate.
* Nimeni nu urmărește activitatea suspectă în jurnalele aplicațiilor și ale API-urilor.
* Jurnalele sunt păstrate doar local și nu există copii de siguranță adecvate.
* Pragurile pentru alerte și procedurile de anunțare a responsabililor lipsesc sau sunt ineficiente. Alertele ajung prea târziu sau trece prea mult timp până le verifică cineva.
* Testele de penetrare și scanările cu instrumente de testare dinamică (DAST), precum Burp sau ZAP, nu declanșează alerte.
* Aplicația nu poate detecta un atac în curs și nu poate anunța imediat sau aproape imediat persoanele potrivite.
* Utilizatorii sau atacatorii pot vedea evenimente și alerte confidențiale. Vezi [A01:2025 – Control defectuos al accesului](A01_2025-Broken_Access_Control.md). Chiar și cu acces restricționat, jurnalele pot expune date de identificare personală sau date medicale care nu ar trebui înregistrate.
* Codificarea greșită a datelor din jurnal permite injecții sau alte atacuri asupra sistemelor de jurnalizare și monitorizare.
* Aplicația nu recunoaște ori tratează greșit erorile și situațiile neobișnuite. În consecință, problema nu apare în jurnal.
* Regulile care stabilesc când se trimite o alertă lipsesc sau nu mai corespund situațiilor actuale.
* Prea multe alarme false copleșesc echipa centrului de operațiuni de securitate (SOC). Alertele importante sunt observate prea târziu sau se pierd.
* Procedura de intervenție pentru o anumită alertă lipsește, este incompletă sau a rămas în urmă.

## Cum poți preveni problema

Alege măsurile potrivite în funcție de riscul aplicației.

* Înregistrează toate eșecurile de autentificare, refuzurile de acces și erorile de validare a datelor pe server. Include suficiente informații pentru a identifica un cont suspect. Păstrează jurnalele destul timp pentru o investigație ulterioară.
* Înregistrează rezultatul fiecărei verificări de securitate, indiferent dacă operațiunea a fost permisă sau refuzată.
* Folosește un format pe care sistemele de gestionare a jurnalelor îl pot citi ușor.
* Codifică datele corect pentru a proteja sistemele de jurnalizare și monitorizare împotriva injecțiilor și altor atacuri.
* Păstrează pentru fiecare tranzacție un istoric protejat împotriva modificării și ștergerii. Poți folosi tabele în care se pot doar adăuga înregistrări.
* Dacă apare o eroare, anulează întreaga tranzacție și reia procesul de la început. Oprește operațiunea în siguranță.
* Trimite o alertă când aplicația sau utilizatorii se comportă suspect. Dă dezvoltatorilor criterii clare, ca să poată implementa funcția sau alege un produs potrivit.
* Echipele DevSecOps și de securitate trebuie să stabilească ce activități urmăresc, când trimit alerte și cum se intervine în fiecare caz. Astfel, echipa SOC poate reacționa rapid.
* Adaugă în aplicație date sau conturi momeală („honeytokens”), de exemplu o înregistrare în baza de date, un cont de utilizator sau un cont de serviciu. Fiindcă nu sunt folosite în activitatea normală, orice acces poate declanșa o alertă cu risc foarte mic de alarmă falsă.
* Opțional, analiza comportamentului și inteligența artificială pot ajuta la reducerea alarmelor false.
* Pregătește sau adoptă un plan de intervenție și recuperare, de exemplu după NIST 800-61, revizia 2 sau una mai recentă. Învață dezvoltatorii să recunoască și să raporteze atacurile și incidentele.

Poți folosi produse comerciale sau cu sursă deschisă pentru protejarea aplicațiilor, de exemplu OWASP ModSecurity Core Rule Set. Pentru a corela evenimentele din jurnale, combinația Elasticsearch, Logstash și Kibana (ELK) oferă panouri de monitorizare și alerte personalizabile. Există și instrumente comerciale care te ajută să reacționezi la atacuri sau să le blochezi aproape în timp real.

## Exemple de atacuri

**Exemplul 1.** Operatorul site-ului unui furnizor de asigurări medicale pentru copii nu a detectat o breșă, fiindcă nu înregistra și nu monitoriza activitatea. O persoană din afara organizației a anunțat furnizorul că un atacator accesase și modificase mii de fișe medicale sensibile din evidențele a peste 3,5 milioane de copii. Investigația a arătat că dezvoltatorii lăsaseră vulnerabilități grave nerezolvate. În lipsa jurnalelor, incidentul ar fi putut dura din 2013, adică peste șapte ani.

**Exemplul 2.** O breșă la furnizorul de găzduire în cloud al unei mari companii aeriene din India a expus datele personale a milioane de pasageri, colectate în peste zece ani. Printre ele se aflau date din pașapoarte și de pe carduri bancare. Furnizorul a anunțat compania aeriană cu întârziere.

**Exemplul 3.** O mare companie aeriană europeană a suferit o breșă care trebuia raportată conform RGPD. Potrivit informațiilor publicate, atacatorii au exploatat vulnerabilități ale aplicației de plată și au colectat peste 400.000 de înregistrări cu date de plată ale clienților. Autoritatea pentru protecția datelor a amendat compania cu 20 de milioane de lire sterline.

## Referințe

-   [OWASP Proactive Controls: C9: Implement Logging and Monitoring](https://top10proactive.owasp.org/archive/2024/the-top-10/c9-security-logging-and-monitoring/)

-   [OWASP Application Security Verification Standard: V16 Security Logging and Error Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)

-   [OWASP Cheat Sheet: Application Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Application_Logging_Vocabulary_Cheat_Sheet.html)

-   [OWASP Cheat Sheet: Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

-   [Data Integrity: Recovering from Ransomware and Other Destructive Events](https://csrc.nist.gov/publications/detail/sp/1800-11/final)

-   [Data Integrity: Identifying and Protecting Assets Against Ransomware and Other Destructive Events](https://csrc.nist.gov/publications/detail/sp/1800-25/final)

-   [Data Integrity: Detecting and Responding to Ransomware and Other Destructive Events](https://csrc.nist.gov/publications/detail/sp/1800-26/final)

-   [Real world example of such failures in Snowflake Breach](https://www.huntress.com/threat-library/data-breach/snowflake-data-breach)

## Tipuri de slăbiciuni asociate (CWE)

* [CWE-117 – Tratarea incorectă a caracterelor speciale la scrierea în jurnal](https://cwe.mitre.org/data/definitions/117.html)
* [CWE-221 – Pierderea informațiilor prin omisiune](https://cwe.mitre.org/data/definitions/221.html)
* [CWE-223 – Omiterea informațiilor relevante pentru securitate](https://cwe.mitre.org/data/definitions/223.html)
* [CWE-532 – Scrierea datelor sensibile în jurnal](https://cwe.mitre.org/data/definitions/532.html)
* [CWE-778 – Jurnalizare insuficientă](https://cwe.mitre.org/data/definitions/778.html)
