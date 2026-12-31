![Sigla OWASP](../assets/TOP_10_logo_Final_Logo_Colour.png)

# Cele mai grave zece riscuri de securitate pentru aplicațiile web

# Introducere

Bine ai venit la a opta ediție OWASP Top 10!

Le mulțumim tuturor celor care ne-au oferit date și celor care și-au împărtășit experiența în sondaj. Fără voi, această ediție nu ar fi fost posibilă. **Vă mulțumim!**

## OWASP Top 10:2025 pe scurt

* [A01:2025 – Control defectuos al accesului](A01_2025-Broken_Access_Control.md)
* [A02:2025 – Setări de securitate greșite](A02_2025-Security_Misconfiguration.md)
* [A03:2025 – Probleme în lanțul de aprovizionare cu software](A03_2025-Software_Supply_Chain_Failures.md)
* [A04:2025 – Erori de criptografie](A04_2025-Cryptographic_Failures.md)
* [A05:2025 – Injecție](A05_2025-Injection.md)
* [A06:2025 – Proiectare nesigură](A06_2025-Insecure_Design.md)
* [A07:2025 – Erori de autentificare](A07_2025-Authentication_Failures.md)
* [A08:2025 – Probleme de integritate a software-ului sau a datelor](A08_2025-Software_or_Data_Integrity_Failures.md)
* [A09:2025 – Probleme cu jurnalele și alertele de securitate](A09_2025-Security_Logging_and_Alerting_Failures.md)
* [A10:2025 – Tratarea greșită a situațiilor excepționale](A10_2025-Mishandling_of_Exceptional_Conditions.md)

## Ce s-a schimbat în 2025

Am introdus două categorii și am inclus o categorie veche în alta. Am încercat să grupăm problemele după cauzele lor. Având în vedere complexitatea dezvoltării și a securității software, unele categorii se suprapun inevitabil.

![Cum se leagă categoriile din 2021 de cele din 2025](../assets/2025-mappings.png)

Folosim două tipuri de identificatori. Un cod **CWE** indică un tip de slăbiciune în software. Un cod **CVE** identifică o vulnerabilitate concretă, raportată public.

* **[A01:2025 – Control defectuos al accesului](A01_2025-Broken_Access_Control.md)** rămâne pe primul loc. În medie, 3,73% dintre aplicațiile testate aveau cel puțin una dintre cele 40 de slăbiciuni din categorie. Linia întreruptă din imagine arată că am inclus aici și atacurile prin care un server este determinat să trimită cereri false (SSRF).
* **[A02:2025 – Setări de securitate greșite](A02_2025-Security_Misconfiguration.md)** urcă de pe locul 5 în 2021 pe locul 2. Am întâlnit mai des greșeli de configurare. Dintre aplicațiile testate, 3,00% aveau cel puțin una dintre cele 16 slăbiciuni din categorie. Tot mai multe funcții ale aplicațiilor depind de configurare.
* **[A03:2025 – Probleme în lanțul de aprovizionare cu software](A03_2025-Software_Supply_Chain_Failures.md)** extinde categoria [A06:2021 – Componente vulnerabile și învechite](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/). Acum acoperă și compromiterea dependențelor, a sistemelor care pregătesc aplicația pentru lansare și a infrastructurii de distribuție. Foarte mulți participanți la sondaj au considerat acest risc prioritar. Categoria are 5 coduri CWE și cele mai puține cazuri raportate, probabil din cauza dificultăților de testare. Sperăm ca testele să se îmbunătățească. Datele CVE arată însă cele mai mari scoruri medii pentru ușurința exploatării și pentru impact.
* **[A04:2025 – Erori de criptografie](A04_2025-Cryptographic_Failures.md)** coboară de pe locul 2 pe 4. În medie, 3,80% dintre aplicații aveau cel puțin una dintre cele 32 de slăbiciuni. Aceste erori duc adesea la dezvăluirea datelor sensibile sau la compromiterea sistemului.
* **[A05:2025 – Injecție](A05_2025-Injection.md)** coboară de pe locul 3 pe 5, între erorile de criptografie și proiectarea nesigură. Este una dintre categoriile cel mai des testate. Cele 38 de coduri CWE au cele mai multe vulnerabilități CVE asociate. Exemplele merg de la rularea de scripturi în paginile altor utilizatori (XSS), frecventă și de obicei cu impact mic, până la injecția SQL, mai rară, dar cu impact mare.
* **[A06:2025 – Proiectare nesigură](A06_2025-Insecure_Design.md)** coboară de pe locul 4 pe 6, depășită de A02 și A03. De la introducerea categoriei în 2021, am observat că echipele analizează mai bine amenințările și acordă mai multă atenție securității încă din etapa de proiectare.
* **[A07:2025 – Erori de autentificare](A07_2025-Authentication_Failures.md)** rămâne pe locul 7. Am scurtat denumirea [Erori de identificare și autentificare](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) pentru a descrie mai precis cele 36 de slăbiciuni. Riscul rămâne important. Folosirea pe scară mai largă a soluțiilor standard de autentificare pare să reducă numărul erorilor.
* **[A08:2025 – Probleme de integritate a software-ului sau a datelor](A08_2025-Software_or_Data_Integrity_Failures.md)** rămâne pe locul 8. Aici analizăm cum verifică aplicația dacă poate avea încredere într-o sursă și dacă un program, un fragment de cod sau un fișier de date a fost modificat. A03 tratează lanțul de aprovizionare în ansamblu.
* **[A09:2025 – Probleme cu jurnalele și alertele de securitate](A09_2025-Security_Logging_and_Alerting_Failures.md)** rămâne pe locul 9. Am schimbat denumirea [Deficiențe de jurnalizare și monitorizare a securității](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/) pentru a sublinia rolul alertelor. Chiar și cele mai bune jurnale ajută prea puțin la depistarea incidentelor dacă nimeni nu primește o alertă la timp. Datele surprind doar o parte din problemă. Comunitatea a votat din nou pentru includerea ei în listă.
* **[A10:2025 – Tratarea greșită a situațiilor excepționale](A10_2025-Mishandling_of_Exceptional_Conditions.md)** este o categorie nouă. Cele 24 de coduri CWE acoperă gestionarea incorectă a erorilor, greșelile de logică, situațiile în care sistemul permite accesul după o eroare și alte reacții greșite la condiții neobișnuite.

## Metodologie

Am clasat 12 categorii pe baza datelor primite. Răspunsurile la sondajul comunității au permis ca două categorii să urce în clasament sau să primească mai multă atenție.

Datele descriu trecutul. Cercetătorii au nevoie de timp pentru a descoperi vulnerabilități și a crea metode de testare. Integrarea testelor în instrumente și procese poate dura de la câteva săptămâni până la câțiva ani. Unele riscuri importante s-ar putea să nu poată fi testate niciodată în mod fiabil la scară largă. De aceea îi întrebăm și pe cei care dezvoltă și protejează aplicații zi de zi ce riscuri importante apar prea rar în date.

## Cum am grupat problemele

La fel ca în 2021, am acceptat date despre orice tip de slăbiciune. Pentru fiecare an începând cu 2021, am cerut numărul de aplicații testate și, pentru fiecare cod CWE, numărul de aplicații în care problema a apărut cel puțin o dată.

Astfel putem estima cât de răspândită este o problemă. O aplicație se numără o singură dată pentru un anumit cod CWE, indiferent dacă problema apare în 4 sau în 4.000 de locuri. Distincția contează deoarece o persoană care testează manual raportează adesea problema o singură dată, iar un instrument automat raportează fiecare apariție separat.

Am trecut de la aproximativ 30 de coduri CWE analizate în 2017 la aproape 400 în 2021 și la 589 în această ediție. Creșterea ne-a obligat să regândim categoriile. Intenționăm să publicăm și analize suplimentare.

Am petrecut câteva luni grupând aceste coduri. Unele descriu cauze, cum ar fi o eroare de criptografie sau o setare greșită. Altele descriu efecte, cum ar fi dezvăluirea datelor sensibile sau întreruperea unui serviciu. Ambele se regăsesc de mult în Top 10 și în catalogul CWE. Am pus accentul pe cauze ori de câte ori a fost posibil, pentru a explica mai ușor cum găsești și remediezi problema.

O categorie cuprinde în medie 25 de coduri CWE. A03 și A09 au câte 5, iar A01 are 40, limita pe care am stabilit-o. La cursuri, organizațiile pot alege din fiecare categorie problemele relevante pentru limbajele și mediile de dezvoltare folosite.

De ce nu alegem doar zece coduri CWE, după modelul clasamentului MITRE cu cele mai periculoase 25 de slăbiciuni software? Avem două motive.

1. Anumite probleme apar doar în unele limbaje sau medii de dezvoltare. O listă prea restrânsă ar fi mai puțin utilă la testare și instruire.
2. Aceeași problemă poate avea mai multe coduri CWE. De exemplu, echipe diferite pot clasifica diferit injecțiile de comenzi, XSS, parolele scrise direct în cod, lipsa validării, depășirea limitelor unei zone de memorie sau stocarea în clar a datelor sensibile. Gruparea îi ajută pe cititori să recunoască mai multe forme ale aceleiași probleme.

Cele zece categorii din 2025 cuprind 248 de coduri CWE. La publicare, [dicționarul disponibil pentru descărcare de la MITRE](https://cwe.mitre.org) avea 968.

## Cum folosim datele pentru a alege categoriile

La fel ca în 2021, am folosit datele CVE ca să estimăm *cât de ușor se poate exploata o vulnerabilitate* și *ce impact tehnic poate avea*. Am extras cu OWASP Dependency Check scorurile din sistemul de evaluare CVSS și le-am grupat după codurile CWE asociate.

Comparația a necesitat cercetare. Versiunea CVSSv3 a încercat să corecteze unele limite ale versiunii 2. S-au schimbat formulele și intervalele de valori. De la un moment dat, înregistrările au început să primească și scoruri în versiunea 3.

În CVSSv2, ambele scoruri puteau ajunge la 10,0. Formula acorda o pondere de 60% ușurinței exploatării și de 40% impactului. În CVSSv3, maximele teoretice au devenit 6,0 și 4,0. După ponderare, în versiunea 3 scorul mediu pentru impact a crescut cu aproape un punct și jumătate, iar cel pentru ușurința exploatării a scăzut cu aproape jumătate de punct.

Datele extrase din National Vulnerability Database (NVD) cu OWASP Dependency Check conțin aproximativ 175.000 de înregistrări CVE asociate unor coduri CWE, față de 125.000 în 2021. Numărul de coduri CWE distincte asociate a crescut de la 241 la 643. Din aproape 220.000 de înregistrări CVE extrase, 160.000 aveau scoruri în versiunea 2, 156.000 în versiunea 3 și 6.000 în versiunea 4. Totalul depășește 220.000 pentru că o vulnerabilitate poate avea mai multe scoruri.

Pentru fiecare cod CWE am grupat vulnerabilitățile cu scoruri CVSS. Am calculat mediile pentru ușurința exploatării și impact, ținând cont de proporția înregistrărilor cu scoruri în versiunea 3 și de cea a înregistrărilor rămase cu scoruri în versiunea 2. Apoi am asociat mediile cu tipurile de slăbiciuni din datele primite, pentru a completa calculul riscului.

De ce nu am folosit CVSS 4.0? Formula s-a schimbat radical. Acum este greu să obținem separat scorurile pentru exploatare și impact. Pentru ediția 2025 nu am găsit la timp o metodă potrivită. Vom încerca din nou pentru edițiile următoare.

## De ce facem un sondaj în comunitate

Datele reflectă în mare parte ce putem testa automat. Specialiștii cu experiență observă și probleme sau tendințe recente care încă nu apar în statistici. Crearea unei metode de testare, automatizarea ei și aplicarea pe un număr mare de aplicații cer timp. Astfel, putem pierde din vedere schimbările din ultimul an.

Alegem opt categorii pe baza datelor. Celelalte două provin din votul comunității Top 10. Astfel, cei care lucrează direct cu aplicațiile pot semnala riscuri majore care lipsesc din date și care s-ar putea să nu apară vreodată în statistici.

## Mulțumiri celor care ne-au oferit date

Organizațiile de mai jos și mai mulți donatori anonimi ne-au oferit date despre peste 2,8 milioane de aplicații. Cu ajutorul lor am alcătuit cel mai mare și mai cuprinzător set de date despre securitatea aplicațiilor. Vă mulțumim!

* Accenture (Praga)
* Mai mulți donatori anonimi
* Bugcrowd
* Contrast Security
* CryptoNet Labs
* Intuitor SoftTech Services
* Orca Security
* Probely
* Semgrep
* Sonar
* usd AG
* Veracode
* Wallarm

## Autori principali

* Andrew van der Stock - X: [@vanderaj](https://x.com/vanderaj)
* Brian Glas - X: [@infosecdad](https://x.com/infosecdad)
* Neil Smithline - X: [@appsecneil](https://x.com/appsecneil)
* Tanya Janca - X: [@shehackspurple](https://x.com/shehackspurple)
* Torsten Gigler - Mastodon: [@torsten_gigler@infosec.exchange](https://infosec.exchange/@torsten_gigler)

## Cum semnalezi probleme și propui modificări

Dacă găsești o greșeală sau vrei să propui o corectură, deschide un tichet sau trimite o propunere de modificare (pull request) pe GitHub.

### Paginile proiectului

* [Pagina principală](https://owasp.org/www-project-top-ten/)
* [Proiectul pe GitHub](https://github.com/OWASP/Top10)
