# Lab 2 – Es. 2 · Riconoscere l'applicazione dal suo ClientHello (JA4)

In questa cattura tutto ciò che segue l'handshake TLS è cifrato, e i PC navigano anche
con i loro browser: l'indirizzo sorgente non basta più. La domanda — quali connessioni
appartengono al malware — va risolta riconoscendo l'*applicazione* che ha generato il
traffico, non la macchina. È possibile perché ogni libreria TLS costruisce il proprio
ClientHello in modo caratteristico, nella scelta e nell'ordine di cipher suite,
estensioni, algoritmi di firma e ALPN.

JA4 riassume questo messaggio in un'impronta della forma `a_b_c`: una prima parte con, tra gli altri
campi, la versione di TLS e il numero di cipher ed estensioni, poi un hash delle cipher suite ordinate e un hash
delle estensioni ordinate seguito dagli algoritmi di firma. Due accorgimenti lo rendono
robusto. I valori GREASE, inseriti a caso dai client per mantenere i server tolleranti,
vengono ignorati; e l'ordinamento rende l'impronta stabile anche con i browser recenti
che rimescolano le estensioni a ogni connessione — proprio il motivo per cui il vecchio
JA3, sensibile all'ordine, non è più affidabile.

L'unica connessione nota, quella verso il dominio C2 `syncbridge.example`, fornisce il
JA4 del malware; cercando quell'impronta nella cattura restano esattamente le sue 8
connessioni. L'esercizio mette in guardia da una scorciatoia: le parti `a` e `b`
dell'impronta coincidono con quelle di Chrome, quindi filtrare solo su di esse
trascinerebbe dentro oltre cento connessioni di browser. Solo l'impronta completa isola
il malware. La prima label dell'SNI di ciascuna connessione, nell'ordine di cattura,
compone il token.

**Filtri Wireshark usati.** Trovare il C2, leggere il suo JA4 e filtrarci sopra:

```
tls.handshake.extensions_server_name contains "syncbridge"
tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```

L'SNI di ogni connessione si porta in elenco con *Apply as Column* su
*Server Name*; la prova della trappola è `tls.handshake.ja4 contains
"t13d1516h2_8daaf6152771"`, che restituisce 143 pacchetti.

**Flag:** `netsec{680f645c7411bde580fb4331d0366677c3985cbac6eb91d2}`
