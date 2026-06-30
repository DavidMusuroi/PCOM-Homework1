# Detalii

Enunțul complet al temei se poate găsi la urmatorul link : https://pcom.pages.upb.ro/tema1/

## Implementare

Subiectul 1

M-am folosit de implementarea de la laboratorul 4 : am verificat checksum-ul, am cautat best route-ul cu LPM, am verificat ca ttl-ul sa fie > 1 si l-am decrementat si dupa am trimis pachetul
mai departe.
In screenshot, am deschis router-ul 0 si am dat wireshark pe el, in host 0 dau ping la host-ul 1, si in poza se pot vedea pachetele cu echo request si reply si in host 2 dau echo la numele meu

Subiectul 2

La acest subiect am folosit o trie binara, unde fiecare nivel reprezinta un bit din ip address. La insert am cautat fiecare bit din prefix pe lungimea mastii si la functia de cautare a celei mai
bune rute, am parcurs arborele de adancime maxim 32 dupa bitii din ip, si actualizez ruta cu nodurile valide, astfel obtinand cel mai lung prefix.

Subiectul 3

Cazul 1 : primesc ARP request, trimit (pe ip-ul bun) ARP reply.

Cazul 2 : primesc ARP reply, adaug intrarea in cache si trimit toate pachetele din coada de asteptare cu MAC-ul corespunzator.

Cazul 3 : nu gasesc MAC-ul next hop-ului, deci salvez pachetul in coada de asteptare si trimit ARP request pt a afla MAC-ul next hop-ului.

In screenshot, am pornit router-ul 0, in host 3 dau echo la numele meu, in host 0 dau ping la host-ul 1 si astfel se poate vedea functionarea corect a ARP-ului : router-ul primeste cererea ARP
(arp request), si apoi raspunde la ea cu un arp reply si tot asa

Subiectul 4

Cazul 1 : Daca nu gasesc o ruta valida trimit un icmp cu tipul 3

Cazul 2 : Daca TTL expira trimit un icmp cu tipul 11

Cazul 3 : Daca primesc echo request corespunzator routerului, trimit echo reply cu tipul 0

In screenshot, in h3 dau echo la numele meu, si dupa deschid router-ul 0 si wireshark-ul in acelasi terminal si in h0 dau ping la h1 si prima linie este pachetul care vine si in a doua apare
raspunsul router-ului : TTL-ul a fost exceded
