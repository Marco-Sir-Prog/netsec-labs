#!/usr/bin/env python3
# =============================================================================
#  Lab 4 - Ex. 2 (Smart lock)
#  This program plays the part of the phone APP.
#
#  The lock does NOT use BLE pairing: it "protects" the commands by encrypting
#  them itself with a fixed-key XOR. From the capture (capture-1.pcap) we
#  recovered both the frame format and the key, so now we know how to build a
#  valid command for ANY challenge the lock sends us -> we can open the door.
#
#  Command/status frame format: 11 bytes, laid out IN CLEAR like this...
#
#      offset:  0      1    2      3   4   5   6      7   8   9   10
#             +----+--------+--+------------------+------------------+
#             | op |  counter  |     challenge     |     CRC-32       |
#             +----+--------+--+------------------+------------------+
#               1B     2B (LE)        4B                 4B (LE)
#
#      op        : 0x01 = open, 0x02 = close  (in the lock's STATUS: 0x00 = ok)
#      counter   : 16-bit little-endian integer; it must be GREATER than every
#                  value the lock has already seen (anti-replay)
#      challenge : the 4 bytes the lock sends on each connection (anti-replay)
#      CRC-32    : standard CRC-32 (zlib's one) of the preceding 7 bytes,
#                  written little-endian
#
#  ...and then ALL 11 bytes are XORed with the 11-byte key.
#  Since ciphertext = plaintext XOR key, and the key is always the same, it is
#  enough to redo the XOR with the same key to get a valid frame.
#
#  Protocol on 9101/tcp (we LISTEN, the checker connects as the lock):
#      lock -> app   NOTIFY 0x<challenge handle>   <challenge, 8 hex digits>
#      app  -> lock  WRITE  0x<command handle>     <frame, 22 hex digits>
#      lock -> app   NOTIFY 0x<status handle>      <status frame>   and closes
# =============================================================================

import socket, zlib, argparse, sys

# --- Data recovered from analyzing the capture (see ricava_chiave.py) --------
KEY        = bytes.fromhex("9913e687207099db1981ee")  # the lock's 11-byte key
CMD_HANDLE = 0x002d   # handle the app writes the command to (from the capture)
OP_OPEN    = 0x01     # "open the door" opcode


def build_frame(op: int, counter: int, challenge: bytes) -> bytes:
    """Builds an encrypted frame (11 bytes) ready to send to the lock."""
    # 1) cleartext part: opcode + counter (2B little-endian) + challenge (4B)
    body  = bytes([op]) + counter.to_bytes(2, "little") + challenge   # 7 bytes
    # 2) CRC-32 (zlib) of the 7 bytes, written little-endian -> 4 more bytes
    crc   = zlib.crc32(body).to_bytes(4, "little")
    # 3) complete cleartext frame = body + crc (11 bytes)
    frame = body + crc
    # 4) "encryption": byte-by-byte XOR with the key
    return bytes(f ^ k for f, k in zip(frame, KEY))


def decode_frame(frame: bytes) -> dict:
    """The inverse operation: removes the XOR and reads the fields (needed for the status)."""
    p = bytes(f ^ k for f, k in zip(frame, KEY))   # XOR with the same key
    return {
        "op":        p[0],
        "counter":   int.from_bytes(p[1:3], "little"),
        "challenge": p[3:7],
        # recompute the CRC over the first 7 bytes and compare with the one received
        "crc_ok":    zlib.crc32(p[0:7]).to_bytes(4, "little") == p[7:11],
    }


def handle(conn, counter: int) -> int:
    """Handles ONE checker connection: one challenge -> one command -> status.
    Returns the next counter value to use."""
    f = conn.makefile("rwb", buffering=0)   # file-like over the socket, unbuffered

    # 1) read the challenge line:  NOTIFY 0x002a 32551b06
    line = f.readline().decode().strip()
    if not line:                             # connection closed with no data
        return counter
    print("  lock ->", line)
    parts = line.split()
    assert parts[0] == "NOTIFY", f"unexpected line: {line}"
    challenge = bytes.fromhex(parts[2])      # the 4 bytes of the challenge
    assert len(challenge) == 4, "the challenge must be 4 bytes"

    # 2) build the "open" command with a never-used counter and reply
    frame = build_frame(OP_OPEN, counter, challenge)
    out = f"WRITE 0x{CMD_HANDLE:04x} {frame.hex()}"
    print("  app  ->", out, f"(op=open counter={counter})")
    f.write((out + "\n").encode())

    # 3) read the lock's status reply and check that it is "success"
    reply = f.readline().decode().strip()
    if reply:
        print("  lock ->", reply)
        st = decode_frame(bytes.fromhex(reply.split()[2]))
        ok = st["op"] == 0x00 and st["crc_ok"]
        print("        status:", "SUCCESS" if ok else f"failed {st}")

    # 4) the next command will have to use an even higher counter
    return counter + 1


def main():
    ap = argparse.ArgumentParser(description="Smart lock app (Lab 4 - Ex. 2)")
    ap.add_argument("--host", default="0.0.0.0",
                    help="address to listen on; 0.0.0.0 = all interfaces, VPN included")
    ap.add_argument("--port", type=int, default=9101)
    ap.add_argument("--start-counter", type=int, default=852,
                    help="first counter to send; it must exceed the last one seen by the lock "
                         "(in the capture it was 851, so it starts from 852)")
    a = ap.parse_args()

    counter = a.start_counter

    # create the TCP server socket and start listening
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # reuse the port right away
    srv.bind((a.host, a.port))
    srv.listen(5)

    print(f"[listening on {a.host}:{a.port}] first counter = {counter}", file=sys.stderr)
    print("Waiting for the checker to connect... (Ctrl+C to stop)", file=sys.stderr)

    try:
        # infinite loop: each accept() waits for the checker's next connection.
        # NB: staying put here is NORMAL, it means it is waiting.
        while True:
            conn, addr = srv.accept()
            print(f"[connection from {addr[0]}:{addr[1]}]")
            with conn:
                counter = handle(conn, counter)   # the counter grows between connections
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
