#!/usr/bin/env python3
# =============================================================================
#  Lab 4 - Es. 2 (Smart lock)
#  Questo programma fa la parte dell'APP del telefono.
#
#  Il lock NON usa il pairing BLE: "protegge" i comandi cifrandoli da solo con
#  uno XOR a chiave fissa. Dalla cattura (capture-1.pcap) abbiamo ricavato sia
#  il formato del frame sia la chiave, quindi ora sappiamo costruire un comando
#  valido per QUALSIASI sfida il lock ci mandi -> possiamo aprire la porta.
#
#  Formato del frame di comando/stato: 11 byte, cosi' disposti IN CHIARO...
#
#      offset:  0      1    2      3   4   5   6      7   8   9   10
#             +----+--------+--+------------------+------------------+
#             | op |  counter  |     challenge     |     CRC-32       |
#             +----+--------+--+------------------+------------------+
#               1B     2B (LE)        4B                 4B (LE)
#
#      op        : 0x01 = apri, 0x02 = chiudi  (nello STATO del lock: 0x00 = ok)
#      counter   : intero 16 bit little-endian; deve essere MAGGIORE di ogni
#                  valore che il lock ha gia' visto (anti-replay)
#      challenge : i 4 byte che il lock manda a ogni connessione (anti-replay)
#      CRC-32    : CRC-32 standard (quello di zlib) dei 7 byte precedenti,
#                  scritto little-endian
#
#  ...e poi TUTTI gli 11 byte vengono messi in XOR con la chiave da 11 byte.
#  Siccome cifrato = chiaro XOR chiave, e la chiave e' sempre la stessa, basta
#  rifare lo XOR con la stessa chiave per ottenere un frame valido.
#
#  Protocollo sulla 9101/tcp (noi ASCOLTIAMO, il checker si collega come lock):
#      lock -> app   NOTIFY 0x<handle sfida>   <sfida, 8 cifre hex>
#      app  -> lock  WRITE  0x<handle comando> <frame, 22 cifre hex>
#      lock -> app   NOTIFY 0x<handle stato>   <frame di stato>   e chiude
# =============================================================================

import socket, zlib, argparse, sys

# --- Dati ricavati dall'analisi della cattura (vedi ricava_chiave.py) --------
KEY        = bytes.fromhex("9913e687207099db1981ee")  # chiave da 11 byte del lock
CMD_HANDLE = 0x002d   # handle su cui l'app scrive il comando (dalla cattura)
OP_OPEN    = 0x01     # opcode "apri la porta"


def build_frame(op: int, counter: int, challenge: bytes) -> bytes:
    """Costruisce un frame cifrato (11 byte) pronto da inviare al lock."""
    # 1) parte in chiaro: opcode + contatore (2B little-endian) + sfida (4B)
    body  = bytes([op]) + counter.to_bytes(2, "little") + challenge   # 7 byte
    # 2) CRC-32 (zlib) dei 7 byte, scritto little-endian -> altri 4 byte
    crc   = zlib.crc32(body).to_bytes(4, "little")
    # 3) frame completo in chiaro = body + crc (11 byte)
    frame = body + crc
    # 4) "cifratura": XOR byte per byte con la chiave
    return bytes(f ^ k for f, k in zip(frame, KEY))


def decode_frame(frame: bytes) -> dict:
    """Operazione inversa: toglie lo XOR e legge i campi (serve per lo stato)."""
    p = bytes(f ^ k for f, k in zip(frame, KEY))   # XOR con la stessa chiave
    return {
        "op":        p[0],
        "counter":   int.from_bytes(p[1:3], "little"),
        "challenge": p[3:7],
        # ricalcolo il CRC sui primi 7 byte e lo confronto con quello ricevuto
        "crc_ok":    zlib.crc32(p[0:7]).to_bytes(4, "little") == p[7:11],
    }


def handle(conn, counter: int) -> int:
    """Gestisce UNA connessione del checker: una sfida -> un comando -> stato.
    Ritorna il prossimo valore di contatore da usare."""
    f = conn.makefile("rwb", buffering=0)   # file-like sul socket, non bufferizzato

    # 1) leggo la riga della sfida:  NOTIFY 0x002a 32551b06
    line = f.readline().decode().strip()
    if not line:                             # connessione chiusa senza dati
        return counter
    print("  lock ->", line)
    parts = line.split()
    assert parts[0] == "NOTIFY", f"riga inattesa: {line}"
    challenge = bytes.fromhex(parts[2])      # i 4 byte della sfida
    assert len(challenge) == 4, "la sfida deve essere di 4 byte"

    # 2) costruisco il comando "apri" con un contatore mai usato prima e rispondo
    frame = build_frame(OP_OPEN, counter, challenge)
    out = f"WRITE 0x{CMD_HANDLE:04x} {frame.hex()}"
    print("  app  ->", out, f"(op=open counter={counter})")
    f.write((out + "\n").encode())

    # 3) leggo lo stato di risposta del lock e controllo che sia "successo"
    reply = f.readline().decode().strip()
    if reply:
        print("  lock ->", reply)
        st = decode_frame(bytes.fromhex(reply.split()[2]))
        ok = st["op"] == 0x00 and st["crc_ok"]
        print("        stato:", "SUCCESS" if ok else f"fallito {st}")

    # 4) il prossimo comando dovra' usare un contatore ancora piu' alto
    return counter + 1


def main():
    ap = argparse.ArgumentParser(description="App dello smart lock (Lab 4 - Es. 2)")
    ap.add_argument("--host", default="0.0.0.0",
                    help="indirizzo su cui ascoltare; 0.0.0.0 = tutte le interfacce, VPN inclusa")
    ap.add_argument("--port", type=int, default=9101)
    ap.add_argument("--start-counter", type=int, default=852,
                    help="primo contatore da inviare; deve superare l'ultimo visto dal lock "
                         "(nella cattura era 851, quindi si parte da 852)")
    a = ap.parse_args()

    counter = a.start_counter

    # creo il socket server TCP e mi metto in ascolto
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # riutilizza la porta subito
    srv.bind((a.host, a.port))
    srv.listen(5)

    print(f"[in ascolto su {a.host}:{a.port}] primo contatore = {counter}", file=sys.stderr)
    print("In attesa che il checker si colleghi... (Ctrl+C per fermare)", file=sys.stderr)

    try:
        # ciclo infinito: ogni accept() aspetta la prossima connessione del checker.
        # NB: restare fermi qui e' NORMALE, vuol dire che si e' in attesa.
        while True:
            conn, addr = srv.accept()
            print(f"[connessione da {addr[0]}:{addr[1]}]")
            with conn:
                counter = handle(conn, counter)   # il contatore cresce tra una conn. e l'altra
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
