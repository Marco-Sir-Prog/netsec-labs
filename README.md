# Network Security – Laboratori

Codice e procedure dei laboratori del corso di Network Security.
Autore: **Marco Caboni — 71/11/00022**

Ogni cartella contiene il codice e/o una spiegazione discorsiva del metodo
(obiettivo, tecnica, procedimento e risultato) di un laboratorio, con i filtri e i
comandi effettivamente usati in coda per la riproducibilità.

## Indice

| Lab | Contenuto | Cartella |
|-----|-----------|----------|
| 1 | Server TCP, HTTP, HTTPS/mTLS, HTTP/3 (QUIC), Onion | [`lab1-server/`](lab1-server/) |
| 2 | Fingerprinting dietro NAT: TCP timestamp (es1), JA4 (es2) | [`lab2-fingerprinting/`](lab2-fingerprinting/) |
| 3 | WPA2: crack PSK + decifratura (es1), KRACK/nonce reuse (es2) | [`lab3-wpa2/`](lab3-wpa2/) |
| 4 | BLE: ricostruzione GATT log (es1), smart lock (es2) | [`lab4-ble/`](lab4-ble/) |

## Flag (testo semplice)

| Lab | Flag |
|-----|------|
| 1 – TCP | `netsec{0n3_l1n3_4t_4_t1m3_7a0aeb30}` |
| 1 – HTTP | `netsec{1m_4_t34p0t_418_e41d70f9}` |
| 1 – HTTPS/mTLS | `netsec{mTLS_wh0_4r3_y0u_ee0e24ab}` |
| 1 – HTTP/3 | `netsec{UDP_bu7_w1th_f33l1ng5_25b2e623}` |
| 1 – Onion | `netsec{h1dd3n_bu7_n0t_f0rg0tt3n_39f03851}` |
| 2 – es1 | `netsec{42ae21685d4956dabf127397577d6edd243b3d8ed6ceca9a}` |
| 2 – es2 | `netsec{680f645c7411bde580fb4331d0366677c3985cbac6eb91d2}` |
| 3 – es1 | `netsec{7999a2a8936263437d330471f8b2bfe4}` |
| 3 – es2 | `netsec{ea5b7700e9fe31f78d52e11d46f88a21}` |
| 4 – es1 | `netsec{bdeacc33c4e54e88aae85612a3edf6b5}` |
| 4 – es2 | `netsec{cr32_1s_n0t_4_m4c_d3539f81}` |

Nel Lab 1 la flag di ogni server è rilasciata dal checker del corso, che si collega
all'indirizzo VPN e ne verifica il comportamento.

> Le flag dei Lab 2–4 dipendono dalla cattura assegnata a ciascuno studente: i valori
> qui sono quelli delle mie catture.

## Requisiti
- **Python 3**. I server del Lab 1 usano la sola libreria standard, con due eccezioni:
  `Genera_certificato.py` usa `cryptography` e `HTTP3lab.py` usa `aioquic`.
- `ricostruisci_log.py` e `ricava_chiave.py` (Lab 4) usano **scapy**
  (`py -m pip install scapy`); gli altri script non hanno dipendenze.
- **Tor** per il servizio onion del Lab 1.
- **Wireshark 4.2+** (per il filtro `double()` del Lab 2-es1 serve la 4.6) e **hashcat**
  per il Lab 3-es1.

## Cosa NON è nel repo
Per dimensione e sicurezza non sono inclusi: le catture `.pcap`, il report, i
certificati e le **chiavi private** (`server.key`), il binario di hashcat. I certificati
si rigenerano con `lab1-server/Genera_certificato.py`; gli altri file sono quelli
assegnati con le consegne.
