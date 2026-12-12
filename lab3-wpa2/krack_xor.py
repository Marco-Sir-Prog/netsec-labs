#!/usr/bin/env python3
# =============================================================================
#  Lab 3 - Es. 2 (KRACK / riuso del nonce in WPA2-CCMP)
#  Recupera la password di login della vittima SENZA conoscere la passphrase.
#
#  IDEA (attacco known-plaintext sullo XOR dei keystream):
#  dopo il riuso del nonce due frame del client sono cifrati con lo STESSO
#  keystream Z, quindi:
#        C1 = P1 XOR Z        C2 = P2 XOR Z
#        C1 XOR C2 = P1 XOR P2   ->   P2 = (C1 XOR C2) XOR P1
#  Di P1 conosciamo il contenuto: e' il corpo del frame #148, cioe' l'upload
#  del modulo spese pubblico (expense-form.txt). Facendo lo XOR dei due corpi
#  cifrati e del chiaro noto si ricostruisce P2, il frame #331 con il login.
#
#  I due corpi cifrati (c148.hex, c331.hex) sono stati esportati da Wireshark
#  con il campo data.data dei due frame che riusano lo stesso PN; il modulo
#  spese (expense-form.txt) e' negli allegati della consegna.
#
#  Uso:  py krack_xor.py              (con c148.hex, c331.hex, expense-form.txt
#                                       nella stessa cartella)
# =============================================================================

# Corpi cifrati dei due frame; [:-8] toglie gli 8 byte del MIC CCMP finale,
# che non fa parte del testo cifrato utile.
c1   = bytes.fromhex(open('c148.hex').read().strip())[:-8]   # frame #148 (chiaro noto)
c2   = bytes.fromhex(open('c331.hex').read().strip())[:-8]   # frame #331 (login da leggere)
form = open('expense-form.txt', 'rb').read()                 # P1 noto = payload del #148

# Si saltano i primi 48 byte di entrambi i corpi: sono gli header LLC/SNAP (8),
# IPv4 (20) e TCP (20), che qui non servono. Da li' in poi c'e' il payload
# applicativo: nel #148 e' il modulo spese noto, nel #331 la richiesta di login.
# zip() si ferma sul piu' corto, cioe' sulla lunghezza del chiaro noto.
rec = bytes(a ^ b ^ f for a, b, f in zip(c1[48:], c2[48:], form))

# Nel testo ricostruito (la richiesta di login) c'e' user=...&password=netsec{...}
print(rec.decode('latin1'))
