# Lab 2 – Es. 1 · Distinguere i PC dietro NAT dai loro orologi

L'ufficio naviga attraverso un NAT, perciò dall'esterno ogni computer appare con lo
stesso indirizzo, `198.51.100.7`: l'indirizzo sorgente non dice più nulla su chi abbia
generato una connessione. Il problema è trovare, a partire dall'unico `POST
/admin/login` presente nella cattura, tutte le altre connessioni fatte dallo stesso PC,
e ricomporre dai loro header `X-Trace` un token di 48 cifre.

La tecnica, descritta da Kohno e colleghi, sfrutta un fatto fisico: ogni macchina ha un
orologio leggermente diverso. L'opzione TCP *timestamp* trasporta un contatore (TSval)
che cresce a una frequenza fissa, caratteristica dell'host.
Se si riportano i TSval di un PC in funzione del tempo reale, essi cadono tutti su una
retta; PC diversi, avendo frequenze e valori di partenza diversi, stanno su rette diverse.
Riconoscere il PC dell'admin significa quindi riconoscere la sua retta.

L'unico `POST /admin/login` fissa un punto su quella retta. Misurando la sua connessione
si ricava la pendenza — circa 1000 tick al secondo — e persino una piccola imperfezione
costante, uno scostamento di +33 ppm, che è lo *skew* dell'orologio su cui si basa
l'intera idea di Kohno. A questo punto basta tenere le richieste il cui TSval resta
vicino alla retta dell'anchor: restano le 22 connessioni dello stesso PC, e i loro
header `X-Trace`, letti nell'ordine dell'indice *n*, ricompongono il token.

La scelta della tolleranza è parte della lezione. Se è troppo stretta, lo skew fa uscire
dalla retta le connessioni più lontane nel tempo e si perdono dei pezzi; se è troppo
larga, si cattura anche un secondo PC, la cui retta dista appena ~318.000 tick e in un
grafico sui miliardi sembra la stessa. Il valore giusto sta comodamente in mezzo.

**Filtri Wireshark usati.** Individuazione dell'anchor e selezione della sua retta:

```
http.request.method == "POST"
http.request && abs(double(tcp.options.timestamp.tsval) - 1711358341 - 1000 * {double(frame.time_relative) - 447.288498}) < 1000
```

(il secondo filtro richiede Wireshark 4.6; una variante basata su TSecr funziona anche
sulla 4.2). L'header `X-Trace` si aggiunge come colonna con *Apply as Column*,
impostando *Occurrence = 4*.

**Flag:** `netsec{42ae21685d4956dabf127397577d6edd243b3d8ed6ceca9a}`
