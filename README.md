# Network Security – Labs

Code and procedures for the labs of the Network Security course.
Author: **Marco Caboni — 71/11/00022**

Each folder contains the code and/or a prose explanation of the method
(objective, technique, procedure and result) of a lab, with the filters and
commands actually used at the end for reproducibility.

## Index

| Lab | Content | Folder |
|-----|---------|--------|
| 1 | TCP, HTTP, HTTPS/mTLS, HTTP/3 (QUIC), Onion servers | [`lab1-server/`](lab1-server/) |
| 2 | Fingerprinting behind NAT: TCP timestamp (es1), JA4 (es2) | [`lab2-fingerprinting/`](lab2-fingerprinting/) |
| 3 | WPA2: PSK crack + decryption (es1), KRACK/nonce reuse (es2) | [`lab3-wpa2/`](lab3-wpa2/) |
| 4 | BLE: GATT log reconstruction (es1), smart lock (es2) | [`lab4-ble/`](lab4-ble/) |

## Flags (plain text)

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

In Lab 1 the flag of each server is released by the course checker, which
connects to the VPN address and verifies its behavior.

> The flags of Labs 2–4 depend on the capture assigned to each student: the
> values here are those of my captures.

## Requirements
- **Python 3**. The Lab 1 servers use the standard library alone, with two
  exceptions: `Genera_certificato.py` uses `cryptography` and `HTTP3lab.py`
  uses `aioquic`.
- `ricostruisci_log.py` and `ricava_chiave.py` (Lab 4) use **scapy**
  (`py -m pip install scapy`); the other scripts have no dependencies.
- **Tor** for the Lab 1 onion service.
- **Wireshark 4.2+** (the `double()` filter of Lab 2-es1 needs 4.6) and
  **hashcat** for Lab 3-es1.

## What is NOT in the repo
The **private keys** (`server.key`) are never published, and the report and the
hashcat binary are left out too. The captures, the certificates (`ca.crt`,
`server.crt`), the course key `netsec.auth` and the other files handed out with
the assignments are included next to the exercise that uses them. To run the
Lab 1 TLS servers, regenerate `server.key` and `server.crt` with
`lab1-server/Genera_certificato.py`.
