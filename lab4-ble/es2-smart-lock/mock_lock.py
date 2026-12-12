#!/usr/bin/env python3
# =============================================================================
#  Finto lock di collaudo (serve SOLO a provare smartlock_app.py in locale).
#
#  Fa quello che fara' il checker del lab: si collega all'app sulla 9101, manda
#  una sfida casuale, controlla il comando che riceve con le regole del vendor
#  (sfida giusta, CRC valido, contatore crescente, opcode = apri) e se e' tutto
#  ok risponde con uno stato di successo. Lo fa due volte: se entrambe le
#  aperture passano, stampa una flag FINTA (quella vera la da' il checker vero).
# =============================================================================

import socket, zlib, os, time, sys

KEY = bytes.fromhex("9913e687207099db1981ee")   # stessa chiave del lock
CH_HANDLE, ST_HANDLE = 0x002a, 0x002f           # handle sfida / stato
last_seen = 851          # il lock ha gia' visto contatori fino a 851 (dalla cattura)

def decode(frame):
    """Toglie lo XOR e restituisce (op, counter, challenge, crc_ok)."""
    p = bytes(f ^ k for f, k in zip(frame, KEY))
    return p[0], int.from_bytes(p[1:3], "little"), p[3:7], \
           (zlib.crc32(p[0:7]).to_bytes(4, "little") == p[7:11])

def build_status(counter, challenge):
    """Costruisce il frame di stato 'successo' (op=0x00) cifrato."""
    body  = bytes([0x00]) + counter.to_bytes(2, "little") + challenge
    frame = body + zlib.crc32(body).to_bytes(4, "little")
    return bytes(f ^ k for f, k in zip(frame, KEY))

def one_open(n):
    """Una singola apertura: manda la sfida, verifica il comando, risponde."""
    global last_seen
    s = socket.create_connection(("127.0.0.1", 9101), timeout=5)
    f = s.makefile("rwb", buffering=0)

    challenge = os.urandom(4)                                   # sfida casuale nuova
    f.write(f"NOTIFY 0x{CH_HANDLE:04x} {challenge.hex()}\n".encode())

    line = f.readline().decode().strip()                        # comando dell'app
    op, counter, ch, crc_ok = decode(bytes.fromhex(line.split()[2]))

    # regole di accettazione del lock:
    ok = (ch == challenge) and crc_ok and (counter > last_seen) and (op == 0x01)
    print(f"apertura#{n}: sfida={challenge.hex()} -> op={op} counter={counter} "
          f"sfida_ok={ch==challenge} crc_ok={crc_ok} counter>visto={counter>last_seen} "
          f"=> {'ACCETTATA' if ok else 'RIFIUTATA'}")

    if ok:
        last_seen = counter                                     # aggiorna l'anti-replay
        f.write(f"NOTIFY 0x{ST_HANDLE:04x} {build_status(counter, challenge).hex()}\n".encode())
    s.close()
    return ok

time.sleep(0.4)                     # da' tempo al server di essere pronto
r1 = one_open(1)
r2 = one_open(2)
print("\nFLAG{ble_xor_is_not_encryption}  <-- FINTA, solo per il test locale"
      if (r1 and r2) else "\nnessuna flag: un'apertura e' stata rifiutata")
sys.exit(0 if (r1 and r2) else 1)
