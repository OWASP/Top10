# Cum creezi un program modern de securitate a aplicațiilor

Listele OWASP Top 10 atrag atenția asupra celor mai importante riscuri dintr-un domeniu. Sunt un punct de plecare. Există și alte riscuri. Ca și în edițiile trecute, recomandăm să creezi un program de securitate a aplicațiilor. Mai jos găsești pași concreți pentru a-l porni și a-l dezvolta.

Dacă ai deja un program, evaluează cât de bine funcționează cu [OWASP SAMM (Software Assurance Maturity Model)](https://owasp.org/www-project-samm/) sau cu DSOMM (DevSecOps Maturity Model). Aceste modele te ajută să alegi ce merită îmbunătățit mai întâi. Oferă multe opțiuni. Poți obține rezultate bune alegând activitățile potrivite pentru echipa și bugetul tău, fără să aplici toate recomandările.

Dacă pornești de la zero sau dacă modelele par prea complicate pentru echipa ta în acest moment, începe cu următorii cinci pași.

## 1. Stabilește prioritățile în funcție de risc

* Află câtă protecție necesită fiecare aplicație pentru ca organizația să își poată desfășura activitatea. Ține cont de legile privind viața privată și de celelalte reguli care se aplică datelor.
* Alege o [metodă comună de evaluare a riscului](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology). Folosește aceiași factori de probabilitate și impact, în funcție de riscul pe care organizația îl poate accepta.
* Evaluează toate aplicațiile și API-urile, stabilește prioritățile și trece rezultatele în [baza de date pentru gestionarea configurațiilor (CMDB)](https://de.wikipedia.org/wiki/Configuration_Management_Database).
* Stabilește ce trebuie verificat și cât de riguroase trebuie să fie verificările.

## 2. Pune bazele programului

* Scrie reguli și standarde clare care stabilesc nivelul minim de securitate pentru toate echipele de dezvoltare.
* Alege măsuri de protecție pe care echipele să le poată refolosi. Arată cum se aplică la proiectare și la scrierea codului.
* Pregătește cursuri obligatorii de securitate. Adaptează temele la rolul fiecărei persoane.

## 3. Include securitatea în activitățile obișnuite

* Stabilește cum vor lucra și cum vor verifica rezultatele echipele care dezvoltă și administrează aplicațiile.
* Analizează amenințările posibile, proiectează aplicația în siguranță și verifică proiectul. Aplică reguli de programare sigură, verifică sursele, fă teste de penetrare și remediază problemele.
* Pune specialiști și servicii de asistență la dispoziția echipelor de proiect și de dezvoltare.
* Examinează și descrie în scris etapele actuale de dezvoltare, activitățile de securitate, instrumentele, regulile și procesele.
* Pentru fiecare proiect nou, adaugă cel puțin o activitate de securitate în fiecare etapă a ciclului de dezvoltare (SDLC). Găsești exemple mai jos. Alege activitățile astfel încât riscul rămas la livrare să fie acceptabil pentru organizație.
* Pentru aplicațiile existente, inclusiv cele vechi, pregătește un plan scris de întreținere. Vezi secțiunea „Exploatarea aplicației și gestionarea schimbărilor”.

## 4. Ajută echipa să învețe

* Organizează cursuri pentru dezvoltatori sau formează câte un coleg în fiecare echipă care să îi ajute pe ceilalți cu întrebările de securitate. Astfel, oamenii rămân la curent cu noutățile, învață să lucreze în siguranță și capătă încredere unii în alții. Actualizăm treptat [ghidul OWASP Security Champions](https://securitychampions.owasp.org/) pentru a te ajuta.
* Proiectul OWASP Education oferă materiale despre securitatea aplicațiilor web. Pentru exerciții practice, încearcă [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) sau [OWASP WebGoat](https://owasp.org/www-project-webgoat/). Pentru noutăți, participă la [conferințe OWASP AppSec](https://owasp.org/events/), [cursuri organizate la conferințe](https://owasp.org/events/) sau [întâlniri ale grupurilor locale OWASP](https://owasp.org/chapters/).

## 5. Arată conducerii ce rezultate obții

* Folosește datele când alegi ce să îmbunătățești și ce să finanțezi. Urmărește respectarea regulilor, activitățile efectuate, vulnerabilitățile introduse și remediate, proporția aplicațiilor verificate, numărul și densitatea defectelor pe tipuri.
* Caută în rezultatele dezvoltării și verificării probleme care se repetă și cauzele lor. Folosește ce ai învățat pentru a îmbunătăți practicile în întreaga organizație. Învață din greșeli și recompensează progresul.

## Procese pe care le poți repeta și măsuri standard de protecție

### Cerințe și resurse

* Stabilește cu cei care vor folosi aplicația cum trebuie să funcționeze și ce reguli trebuie să respecte. Discutați cum veți proteja confidențialitatea, autenticitatea, integritatea și disponibilitatea tuturor datelor.
* Adună cerințele tehnice. Include funcțiile de securitate și condițiile în care trebuie să funcționeze aplicația. Folosește ca ghid [standardul OWASP de verificare a securității aplicațiilor (ASVS)](https://owasp.org/www-project-application-security-verification-standard/).
* Negociază un buget pentru proiectare, dezvoltare, testare și exploatare. Include costurile de securitate.
* Treci activitățile de securitate în calendarul proiectului.
* Dacă răspunzi de securitate, prezintă-te la prima întâlnire ca echipa să știe cui să îi ceară ajutor.

### Cereri de ofertă și contracte

* Discută cu dezvoltatorii interni sau externi cerințele programului, inclusiv etapele de dezvoltare și bunele practici.
* Evaluează cât de bine răspunde oferta fiecărei cerințe tehnice, inclusiv pentru planificare și proiectare.
* Negociază cerințele de proiectare și securitate, celelalte condiții tehnice și acordurile privind nivelul serviciilor (SLA).
* Folosește modele și liste de verificare, cum ar fi [anexa OWASP pentru contractele de dezvoltare de software sigur](https://owasp.org/www-community/OWASP_Secure_Software_Contract_Annex). **Atenție!** Anexa se bazează pe dreptul contractual din SUA. Cere sfatul unui jurist calificat înainte de a o folosi.

### Planificare și proiectare

* Stabilește planul și soluția tehnică împreună cu dezvoltatorii și colegii implicați, inclusiv specialiștii în securitate.
* Cu ajutorul specialiștilor, alege arhitectura, măsurile de protecție și verificările potrivite pentru amenințările anticipate.
* Costă mai puțin să incluzi protecția în proiectul inițial al aplicației și al API-urilor decât să o adaugi ulterior. Începe cu [ghidurile practice OWASP](https://cheatsheetseries.owasp.org/index.html) și [măsurile preventive OWASP](https://top10proactive.owasp.org/).
* Identifică amenințările și analizează cum ar putea afecta aplicația. Vezi [ghidul OWASP despre modelarea amenințărilor](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).
* Învață-i pe arhitecții software principiile și modelele de proiectare sigură și cere-le să le aplice unde se potrivesc.
* Urmărește împreună cu dezvoltatorii traseul datelor prin sistem.
* Descrie nevoile de securitate din perspectiva utilizatorului, alături de celelalte cerințe de utilizare.

### Dezvoltarea în siguranță

* Folosește [OWASP SAMM](https://owasp.org/www-project-samm/) pentru a elabora și aplica o strategie potrivită riscurilor organizației tale. Modelul ajută la îmbunătățirea modului în care dezvoltați aplicații și API-uri.
* Oferă cursuri de programare sigură și alte cursuri care îi ajută pe dezvoltatori să creeze aplicații mai robuste.
* Verifică sursele folosind [ghidul OWASP pentru analiza codului](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html).
* Oferă instrumente de securitate și arată echipei cum să le folosească. Include analiza codului fără a-l rula, analiza componentelor software și verificarea codului pentru secrete expuse și pentru probleme în [infrastructura definită prin cod (IaC)](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html).
* Unde poți, adaugă protecții tehnice care îi îndrumă pe dezvoltatori către alegeri sigure.
* E greu să creezi protecții eficiente și ușor de folosit. Oferă setări implicite sigure și fă în așa fel încât soluția cea mai sigură să fie și cea mai simplă. Consultă [ghidurile practice OWASP](https://cheatsheetseries.owasp.org/index.html). Multe cadre moderne de dezvoltare oferă deja funcții pentru autorizare, validare și prevenirea cererilor falsificate între site-uri (CSRF).
* Oferă extensii de securitate pentru mediul de dezvoltare (IDE) și încurajează folosirea lor.
* Pune la dispoziție un instrument pentru gestionarea secretelor, licențele și instrucțiunile necesare.
* Oferă un sistem privat de inteligență artificială (IA). Ideal, conectează-l la un server care caută informații în documentația de securitate înainte de a genera răspunsuri (RAG). Adaugă instrucțiuni testate de echipă și un server MCP care poate apela instrumentele de securitate aprobate. Arată-le colegilor cum să folosească IA în siguranță, fiindcă probabil o vor folosi oricum.

### Testarea continuă a securității

* Verifică funcțiile tehnice și integrarea cu infrastructura IT. Coordonează testele care verifică nevoile organizației.
* Testează atât utilizarea obișnuită, cât și posibilele abuzuri. Verifică aspectele tehnice și regulile de funcționare ale aplicației.
* Adaptează testele la procesele interne, la protecția necesară și la amenințările probabile.
* Oferă un mediu sigur de testare, instruire și instrumente care generează date de intrare neașteptate sau analizează aplicația în timp ce rulează (DAST). Poți și să faci testele pentru echipă sau să angajezi un specialist.
* Dacă ai nevoie de garanții solide, ia în calcul un test formal de penetrare, teste de performanță și teste la sarcină extremă.
* Ajută dezvoltatorii să decidă ce probleme raportate trebuie rezolvate. Asigură-te că managerii le alocă timp.

### Lansare

* Pune aplicația în funcțiune și, dacă e nevoie, fă trecerea de la aplicațiile vechi.
* Finalizează documentația, inclusiv descrierea arhitecturii de securitate și înregistrările din CMDB.

### Exploatarea aplicației și gestionarea schimbărilor

* Stabilește reguli pentru administrarea securității, inclusiv pentru instalarea corecțiilor.
* Explică utilizatorilor cum să lucreze în siguranță. Rezolvă situațiile în care măsurile de protecție îngreunează folosirea aplicației.
* Planifică și coordonează trecerea la versiuni noi ale aplicației, sistemului de operare, programelor intermediare și bibliotecilor.
* Inventariază toate aplicațiile și detaliile importante. Actualizează CMDB, descrierea arhitecturii și a măsurilor de protecție, procedurile de intervenție și documentația proiectului.
* Verifică dacă toate aplicațiile înregistrează evenimente, sunt monitorizate și trimit alerte. Adaugă funcțiile care lipsesc.
* Stabilește proceduri eficiente pentru actualizări și corecții.
* Programează verificări regulate ale codului, aplicației în funcțiune, secretelor, infrastructurii definite prin cod și componentelor software.
* Stabilește prin SLA termenele de remediere a problemelor de securitate.
* Oferă angajaților și, pe cât posibil, clienților o cale de a raporta probleme.
* Pregătește o echipă de intervenție care recunoaște atacurile și știe să folosească instrumentele de monitorizare și diagnosticare.
* Folosește instrumente care blochează atacurile automate.
* Verifică și întărește securitatea configurațiilor cel puțin anual.
* Fă teste de penetrare cel puțin o dată pe an sau mai des, în funcție de nivelul de siguranță cerut.
* Stabilește proceduri și alege instrumente pentru protejarea lanțului de aprovizionare cu software.
* Pregătește și actualizează planuri pentru continuarea activității și reluarea ei după dezastre. Include aplicațiile esențiale și instrumentele cu care le întreții.

### Scoaterea din uz

* Arhivează datele pe care trebuie să le păstrezi. Șterge în siguranță toate celelalte date.
* Retrage aplicația în siguranță. Elimină conturile, rolurile și permisiunile care nu mai sunt folosite.
* Marchează aplicația în CMDB ca scoasă din uz.

## Folosirea OWASP Top 10 ca standard

OWASP Top 10 explică riscurile. Încă de la prima ediție, din 2003, multe organizații îl folosesc și ca standard de securitate a aplicațiilor. Pentru programare sau testare, lista acoperă doar minimul de la care să pornești.

Unele riscuri sunt greu de testat. De exemplu, majoritatea testelor nu pot identifica [A06:2025 – Proiectare nesigură](A06_2025-Insecure_Design.md). La fel, pentru a afla dacă echipa înregistrează și urmărește eficient evenimentele, trebuie să discuți cu oamenii și să examinezi câteva intervenții reale. Analiza statică poate semnala lipsa codului de jurnalizare. Îi este însă greu să stabilească dacă aplicația înregistrează încălcări grave ale regulilor de funcționare sau de acces. Un test de penetrare poate declanșa o intervenție doar în mediul de testare, care rareori este supravegheat la fel ca mediul de producție.

Tabelul arată când recomandăm fiecare resursă.

<table>
  <tr><th>Scop</th><th>OWASP Top 10:2025</th><th>Standardul OWASP ASVS</th></tr>
  <tr><td>Familiarizare cu riscurile</td><td>Da</td><td></td></tr>
  <tr><td>Instruire</td><td>Nivel introductiv</td><td>Instruire completă</td></tr>
  <tr><td>Proiectare și arhitectură</td><td>Uneori</td><td>Da</td></tr>
  <tr><td>Standard de programare</td><td>Minimul necesar</td><td>Da</td></tr>
  <tr><td>Verificarea securității codului</td><td>Minimul necesar</td><td>Da</td></tr>
  <tr><td>Listă de verificare între colegi</td><td>Minimul necesar</td><td>Da</td></tr>
  <tr><td>Teste unitare</td><td>Uneori</td><td>Da</td></tr>
  <tr><td>Teste de integrare</td><td>Uneori</td><td>Da</td></tr>
  <tr><td>Teste de penetrare</td><td>Minimul necesar</td><td>Da</td></tr>
  <tr><td>Ce pot acoperi instrumentele</td><td>Minimul necesar</td><td>Da</td></tr>
  <tr><td>Protejarea lanțului de aprovizionare</td><td>Uneori</td><td>Da</td></tr>
</table>

Dacă ai nevoie de un standard, recomandăm [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) (ASVS). Cerințele lui pot fi verificate și testate în toate etapele dezvoltării.

Pentru furnizorii de instrumente, OWASP consideră ASVS singura alegere acceptabilă. Niciun instrument nu poate detecta, testa sau preveni în totalitate riscuri precum [A06:2025 – Proiectare nesigură](A06_2025-Insecure_Design.md). De aceea OWASP respinge afirmațiile că un produs acoperă integral Top 10.
