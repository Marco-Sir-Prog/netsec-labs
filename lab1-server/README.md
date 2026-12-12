# Lab 1 – Server (TCP, HTTP, HTTPS/mTLS, HTTP/3, Onion)

Questo laboratorio è di costruzione, non di attacco: cinque server in Python, scritti con
la libreria standard ovunque basti, per vedere da vicino come questi protocolli si
comportano "sul filo". Un checker del corso si collega all'indirizzo VPN, verifica il
comportamento di ogni server e, se è corretto, rilascia la flag.

| Server | File | Porta | Dipendenze |
|--------|------|-------|------------|
| TCP a righe | `TCPlab.py` | 9001/tcp | – |
| HTTP, mini API | `HTTPlab.py` | 8080/tcp | – |
| HTTPS + mTLS | `HTTPSlab.py` | 8443 e 8444/tcp | certificato da `Genera_certificato.py` (`cryptography`) |
| HTTP/3 | `HTTP3lab.py` | 4433/udp e 4433/tcp | `aioquic` |
| Onion | `OnionLab.py` | 8090/tcp | Tor |

## TCP (`TCPlab.py`)

TCP trasporta un flusso di byte, non messaggi distinti. Il server accoda a un buffer ciò
che restituisce `recv` e, finché il buffer contiene un `\n`, ne stacca la prima riga e
risponde: così più comandi in un unico segmento e un comando spezzato su due vengono
gestiti allo stesso modo. Lo store chiave–valore è un dizionario condiviso da tutte le
connessioni, protetto da un lock perché ogni client gira in un proprio thread.

**Flag:** `netsec{0n3_l1n3_4t_4_t1m3_7a0aeb30}`

## HTTP (`HTTPlab.py`)

Costruito su `http.server`, che fa già il parsing delle richieste e avvia un thread per
client: il codice decide solo cosa rispondere. `/echo` restituisce in JSON il parametro
`msg` decodificato. `/notes` è una piccola risorsa REST in cui la lezione sta nei codici
di stato: 201 alla creazione, 204 alla cancellazione, 404 per una nota assente o un id
non numerico, 405 per un metodo non supportato, 415 per un content type sbagliato, 400
per un JSON malformato.

**Flag:** `netsec{1m_4_t34p0t_418_e41d70f9}`

## HTTPS e mTLS (`HTTPSlab.py`)

Il socket in ascolto di `http.server` viene avvolto da un `SSLContext`. Il certificato
self-signed contiene `server.netsec.lab` tra i SAN, il nome che il checker invia come SNI.
Un login corretto salva un token casuale e lo restituisce in un cookie `Secure` e
`HttpOnly`; `/me` cerca quel token. La porta 8444 usa un secondo contesto che richiede un
certificato client firmato dalla CA del corso: gli altri client falliscono già
nell'handshake, prima di qualunque richiesta HTTP. `/whoami` restituisce il CN del
certificato client.

**Flag:** `netsec{mTLS_wh0_4r3_y0u_ee0e24ab}`

## HTTP/3 (`HTTP3lab.py`)

QUIC è fornito da `aioquic`. Una sola funzione risponde a tutti i percorsi ed è usata da
entrambi i front end: HTTPS su TCP, che annuncia `Alt-Svc: h3=":4433"`, e HTTP/3 su UDP.
Per `/hash` il gestore QUIC tiene un buffer per ogni stream id e calcola lo SHA-256 quando
lo stream termina: è ciò che tiene separate le richieste parallele sulla stessa
connessione.

**Flag:** `netsec{UDP_bu7_w1th_f33l1ng5_25b2e623}`

## Onion (`OnionLab.py`)

Tor inoltra il servizio onion v3 a un unico server HTTP sulla porta 8090. L'indirizzo
onion e l'indirizzo VPN arrivano allo stesso processo, quindi il token inviato a `/claim`
via Tor è lo stesso che si rilegge dalla VPN: lo stato è condiviso senza altro. Il servizio
e l'autorizzazione client si configurano in Tor, nel `torrc`:

```
HiddenServiceDir <cartella-del-servizio>
HiddenServicePort 80 127.0.0.1:8090
```

La chiave pubblica del corso (`netsec.auth`, dagli allegati) va copiata in
`<cartella-del-servizio>/authorized_clients/`: da quel momento un client senza la chiave
viene rifiutato. L'indirizzo `.onion` si legge nel file `hostname` della stessa cartella.

**Flag:** `netsec{h1dd3n_bu7_n0t_f0rg0tt3n_39f03851}`

## Come avviarli

Su Windows: `py <file>.py`. I certificati **non** sono nel repo (le chiavi private non si
pubblicano); si rigenerano con

```
py -m pip install cryptography
py Genera_certificato.py
```

che crea `server.key` e `server.crt` per `server.netsec.lab`, usati da `HTTPSlab.py` e
`HTTP3lab.py`. Per il solo mTLS serve anche `ca.crt`, la CA del corso dagli allegati della
consegna. Per HTTP/3 va aperta nel firewall la porta 4433/udp.
