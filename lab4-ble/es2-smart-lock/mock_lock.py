#!/usr/bin/env python3
# =============================================================================
#  Mock test lock (ONLY to try smartlock_app.py locally).
#
#  It does what the lab checker will do: it connects to the app on 9101, sends
#  a random challenge, checks the command it receives against the vendor's
#  rules (right challenge, valid CRC, increasing counter, opcode = open) and,
#  if everything is ok, replies with a success status. It does this twice: if
#  both openings pass, it prints a FAKE flag (the real one is given by the
#  real checker).
# =============================================================================

import socket, zlib, os, time, sys

KEY = bytes.fromhex("9913e687207099db1981ee")   # same key as the lock
CH_HANDLE, ST_HANDLE = 0x002a, 0x002f           # challenge / status handles
last_seen = 851          # the lock has already seen counters up to 851 (from the capture)

def decode(frame):
    """Removes the XOR and returns (op, counter, challenge, crc_ok)."""
    p = bytes(f ^ k for f, k in zip(frame, KEY))
    return p[0], int.from_bytes(p[1:3], "little"), p[3:7], \
           (zlib.crc32(p[0:7]).to_bytes(4, "little") == p[7:11])

def build_status(counter, challenge):
    """Builds the 'success' status frame (op=0x00), encrypted."""
    body  = bytes([0x00]) + counter.to_bytes(2, "little") + challenge
    frame = body + zlib.crc32(body).to_bytes(4, "little")
    return bytes(f ^ k for f, k in zip(frame, KEY))

def one_open(n):
    """A single opening: sends the challenge, verifies the command, replies."""
    global last_seen
    s = socket.create_connection(("127.0.0.1", 9101), timeout=5)
    f = s.makefile("rwb", buffering=0)

    challenge = os.urandom(4)                                   # fresh random challenge
    f.write(f"NOTIFY 0x{CH_HANDLE:04x} {challenge.hex()}\n".encode())

    line = f.readline().decode().strip()                        # command from the app
    op, counter, ch, crc_ok = decode(bytes.fromhex(line.split()[2]))

    # lock acceptance rules:
    ok = (ch == challenge) and crc_ok and (counter > last_seen) and (op == 0x01)
    print(f"opening#{n}: challenge={challenge.hex()} -> op={op} counter={counter} "
          f"challenge_ok={ch==challenge} crc_ok={crc_ok} counter>seen={counter>last_seen} "
          f"=> {'ACCEPTED' if ok else 'REJECTED'}")

    if ok:
        last_seen = counter                                     # update the anti-replay
        f.write(f"NOTIFY 0x{ST_HANDLE:04x} {build_status(counter, challenge).hex()}\n".encode())
    s.close()
    return ok

time.sleep(0.4)                     # gives the server time to be ready
r1 = one_open(1)
r2 = one_open(2)
print("\nFLAG{ble_xor_is_not_encryption}  <-- FAKE, only for the local test"
      if (r1 and r2) else "\nno flag: one opening was rejected")
sys.exit(0 if (r1 and r2) else 1)
