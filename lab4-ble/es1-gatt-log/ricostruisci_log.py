#!/usr/bin/env python3
# Network Security - Lab 4, Es. 1 (GATT log)
# Ricostruisce il log del sensore ENV-MeetingRoom da una cattura BLE (link layer)
# e stampa solo la flag.
#
# Uso: py ricostruisci_log.py           (con capture-1.pcap nella stessa cartella)

import re

from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE                                    # link layer: porta l'access address
from scapy.layers.bluetooth import ATT_Handle_Value_Notification as Notifica  # ATT, opcode 0x1b

# I due valori trovati in Wireshark
ACCESS_ADDRESS = 0xDA0E3CB8  # CONNECT_IND verso ENV-MeetingRoom (frame 184): Link Layer Data > Access Address
HANDLE_LOG = 0x0027          # Read By Type Response (frame 210): value handle della 6e400001-... (Log Data)

# Dizionario seq -> testo. Un seq ripetuto finisce sulla stessa chiave:
# i duplicati spariscono da soli, senza codice apposta.
pezzi = {}

for pkt in rdpcap("capture-1.pcap"):  # legge tutti i pacchetti della cattura
    # 1) Solo la connessione con ENV-MeetingRoom: advertising (0x8e89bed6) e
    #    connessione con ENV-Kitchen hanno access address diversi.
    # 2) Solo le Handle Value Notification: scapy le riconosce da solo seguendo
    #    gli strati BTLE_DATA -> L2CAP_Hdr -> ATT_Hdr.
    if BTLE in pkt and pkt[BTLE].access_addr == ACCESS_ADDRESS and Notifica in pkt:
        n = pkt[Notifica]

        # 3) Solo l'handle del Log Data: così scartiamo la temperatura (0x0023)
        #    e la notifica di fine scarico (0x002a).
        if n.gatt_handle == HANDLE_LOG:
            v = bytes(n.value)                     # campo Value = seq (2 byte) | testo
            seq = int.from_bytes(v[:2], "little")  # little-endian: 22 00 -> 0x0022 = 34
            pezzi[seq] = v[2:]                     # il resto è un pezzo del log, in ASCII

# 4) Controllo: i seq devono andare da 0 al massimo senza buchi.
#    Se ne manca qualcuno lo segnalo, perché la flag potrebbe essere incompleta.
mancanti = [s for s in range(max(pezzi) + 1) if s not in pezzi]
if mancanti:
    print("Attenzione, seq mancanti:", mancanti)

# 5) Ricostruzione: ordino i seq e incollo i pezzi uno dopo l'altro.
log = b"".join(pezzi[s] for s in sorted(pezzi)).decode()

# 6) Una flag ha la forma parola{...}: la cerco nel log e stampo solo quella.
flag = re.search(r"\w+\{[^}]*\}", log)
print(flag.group() if flag else "Flag non trovata")
