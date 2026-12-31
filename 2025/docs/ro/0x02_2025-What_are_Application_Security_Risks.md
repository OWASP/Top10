# Ce riscuri de securitate au aplicațiile?

Cineva poate folosi aplicația în mai multe feluri pentru a face rău organizației tale. Fiecare cale de atac merită analizată.

![Cum se combină probabilitatea unui atac și efectele sale în calculul riscului](../assets/2025-algorithm-diagram.png)

<table>
  <tr><th>Ce analizăm</th><th>Cum evaluăm</th></tr>
  <tr><td>Cine ar putea ataca?</td><td>Depinde de mediul în care funcționează aplicația și se schimbă odată cu situația.</td></tr>
  <tr><td>Pe ce cale ar putea avea loc atacul?</td><td>Depinde de cât de expusă este aplicația în mediul respectiv.</td></tr>
  <tr><td>Cât de ușor se poate exploata problema?</td><td>Folosim media ponderată a scorurilor de exploatare.</td></tr>
  <tr><td>Cât de probabil este să lipsească o măsură de protecție?</td><td>Folosim incidența medie a problemei, ținând cont de acoperirea testelor.</td></tr>
  <tr><td>Ce efecte tehnice ar avea atacul?</td><td>Folosim media ponderată a scorurilor de impact.</td></tr>
  <tr><td>Cum ar fi afectată activitatea organizației?</td><td>Fiecare organizație își evaluează propriile pierderi posibile.</td></tr>
</table>

Pentru clasament folosim factorii pe care îi putem compara între organizații. Estimăm cât de ușor poate fi exploatată o slăbiciune, cât de probabil este să lipsească protecția necesară și ce efecte tehnice ar avea un atac.

Imaginează-ți că o organizație civică publică informații de interes public, iar un spital păstrează fișe medicale confidențiale. Ambele folosesc același sistem de gestionare a conținutului (CMS). Cine ar încerca să intre în sistem, cu ce scop și ce pagube ar produce? Răspunsurile pot fi foarte diferite.

Analizează cât de expusă este aplicația ta și ce consecințe ar avea un incident pentru organizație. Ține cont de domeniul de activitate și de zona geografică. Ia în calcul atât atacurile care vizează direct organizația, cât și pe cele lansate în masă.

## Cum alegem și ordonăm categoriile

În 2017 am estimat probabilitatea pe baza incidenței. Apoi, pornind de la experiența de zeci de ani a echipei, am discutat cât de ușor se poate exploata și detecta fiecare problemă și ce impact tehnic ar avea. În 2021 am început să folosim scorurile CVSSv2 și CVSSv3 din baza de date NVD. În 2025 am păstrat această metodă.

La fel ca în 2021, am folosit datele CVE ca să estimăm *cât de ușor se poate exploata o vulnerabilitate* și *ce impact tehnic poate avea*. Am extras cu OWASP Dependency Check scorurile din sistemul de evaluare CVSS și le-am grupat după codurile CWE asociate.

Comparația a necesitat cercetare. Versiunea CVSSv3 a încercat să corecteze unele limite ale versiunii 2. S-au schimbat formulele și intervalele de valori. De la un moment dat, înregistrările au început să primească și scoruri în versiunea 3.

În CVSSv2, ambele scoruri puteau ajunge la 10,0. Formula acorda o pondere de 60% ușurinței exploatării și de 40% impactului. În CVSSv3, maximele teoretice au devenit 6,0 și 4,0. După ponderare, în versiunea 3 scorul mediu pentru impact a crescut cu aproape un punct și jumătate, iar cel pentru ușurința exploatării a scăzut cu aproape jumătate de punct.

Datele extrase din National Vulnerability Database (NVD) cu OWASP Dependency Check conțin aproximativ 175.000 de înregistrări CVE asociate unor coduri CWE, față de 125.000 în 2021. Numărul de coduri CWE distincte asociate a crescut de la 241 la 643. Din aproape 220.000 de înregistrări CVE extrase, 160.000 aveau scoruri în versiunea 2, 156.000 în versiunea 3 și 6.000 în versiunea 4. Totalul depășește 220.000 pentru că o vulnerabilitate poate avea mai multe scoruri.

Pentru fiecare cod CWE am grupat vulnerabilitățile cu scoruri CVSS. Am calculat mediile pentru ușurința exploatării și impact, ținând cont de proporția înregistrărilor cu scoruri în versiunea 3 și de cea a înregistrărilor rămase cu scoruri în versiunea 2. Apoi am asociat mediile cu tipurile de slăbiciuni din datele primite, pentru a completa calculul riscului.

De ce nu am folosit CVSS 4.0? Formula s-a schimbat radical. Acum este greu să obținem separat scorurile pentru exploatare și impact. Pentru ediția 2025 nu am găsit la timp o metodă potrivită. Vom încerca din nou pentru edițiile următoare.

Pentru fiecare tip de slăbiciune (CWE), calculăm ce procent dintre aplicațiile testate de o organizație într-o anumită perioadă a avut problema respectivă. Aceasta este **incidența**. Dacă problema apare de mai multe ori în aceeași aplicație, o numărăm o singură dată.

**Acoperirea** arată ce procent din aplicațiile tuturor organizațiilor a fost verificat pentru acea slăbiciune. Cu cât acoperirea este mai mare, cu atât eșantionul este mai reprezentativ și putem avea mai multă încredere în incidența calculată.

Am ajustat ponderile din formula folosită în 2021.

`Scor de risc = (incidența maximă % × 1.000) + (acoperirea maximă % × 100) + (ușurința medie a exploatării × 10) + (impactul mediu × 20) + (numărul total de cazuri ÷ 10.000)`

Scorurile au variat de la 621,60 pentru controlul defectuos al accesului până la 271,08 pentru erorile de gestionare a memoriei. Metoda are limite, dar ne ajută să ordonăm categoriile după risc.

O dificultate tot mai mare este să stabilim ce anume numărăm ca aplicație. Un sistem poate cuprinde multe microservicii sau alte componente mici. Dacă o organizație testează mai multe depozite de cod, câte aplicații reprezintă ele? În ediția următoare s-ar putea să adaptăm analiza și calculul scorurilor la aceste schimbări și la folosirea tot mai largă a CVSSv4.

## Ce înseamnă indicatorii din tabele

* **Coduri CWE asociate** – câte tipuri de slăbiciuni a inclus echipa Top 10 în categorie.
* **Incidență** – procentul de aplicații afectate de o anumită slăbiciune dintre cele testate de o organizație într-un an.
* **Ușurința exploatării, scor ponderat** – scorul de exploatare din CVSSv2 și CVSSv3 pentru vulnerabilitățile CVE asociate unui cod CWE, adus la o scară de 10 puncte.
* **Impact ponderat** – scorul de impact din aceleași surse, adus la o scară de 10 puncte.
* **Acoperire** – procentul de aplicații verificate pentru un anumit cod CWE, luând în calcul toate organizațiile.
* **Total cazuri** – numărul total de aplicații în care s-au găsit slăbiciunile din categorie.
* **Total CVE** – numărul de vulnerabilități din NVD asociate codurilor CWE din categorie.

**Formula de calcul**

`Scor de risc = (incidența maximă % × 1.000) + (acoperirea maximă % × 100) + (ușurința medie a exploatării × 10) + (impactul mediu × 20) + (numărul total de cazuri ÷ 10.000)`
