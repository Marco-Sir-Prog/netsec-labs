# Lab 2 – Fingerprinting dietro NAT

Due esercizi di analisi del traffico, risolti in Wireshark senza codice: in entrambi
l'indirizzo sorgente non distingue nulla e bisogna riconoscere chi ha generato una
connessione da come è fatta.

- **[es1-tcp-timestamp.md](es1-tcp-timestamp.md)** — distinguere i PC dietro un NAT dalla
  retta dei loro TCP timestamp (clock skew).
  Flag: `netsec{42ae21685d4956dabf127397577d6edd243b3d8ed6ceca9a}`.
- **[es2-ja4.md](es2-ja4.md)** — riconoscere il malware dall'impronta JA4 del suo
  ClientHello. Flag: `netsec{680f645c7411bde580fb4331d0366677c3985cbac6eb91d2}`.
