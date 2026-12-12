#!/usr/bin/env python3
"""
Lab 4 - Ex. 2 (Smart lock) - recovers the key from the capture.
Redoes in code the Wireshark steps (known-plaintext attack on the XOR).

IDEA: the frame is encrypted with  ciphertext = plaintext XOR key  and the key
is always the same. So if I know the plaintext of a frame, I recover the key
with  key = plaintext XOR ciphertext. And I know almost all of the plaintext:
  - bytes 3..6 : the CHALLENGE travels in clear in notification 0x2a;
  - byte 0     : in the STATUS the opcode is 0x00 (success), constant;
  - bytes 1..2 : the COUNTER is the value read (handle 0x32) + 1;
  - bytes 7..10: the CRC-32 (zlib) of the first 7 bytes I compute myself.
The script recovers the key and checks that it rebuilds all the frames.

Usage:  py ricava_chiave.py capture-1.pcap
Requires scapy (pip install scapy).
"""
import sys, zlib
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE_CONNECT_REQ
from scapy.layers.bluetooth import ATT_Hdr

# handles used by the lock (read straight from the packets: there is no discovery)
H_COUNTER, H_CHALLENGE, H_COMMAND, H_STATUS = 0x0032, 0x002a, 0x002d, 0x002f

def extract(path):
    """One record per connection: (counter_read, challenge, command_frame, status_frame)."""
    conns, cur = [], None
    for p in rdpcap(path):
        if p.haslayer(BTLE_CONNECT_REQ):
            if cur: conns.append(cur)
            cur = {}
            continue
        if cur is None or not p.haslayer(ATT_Hdr):
            continue
        att = p[ATT_Hdr]; raw = bytes(att.payload)
        if att.opcode == 0x0b:                       # Read Response -> counter
            cur["counter"] = int.from_bytes(raw, "little")
        elif att.opcode == 0x1b:                     # Notification
            h, v = int.from_bytes(raw[:2], "little"), raw[2:]
            if h == H_CHALLENGE: cur["challenge"] = v
            elif h == H_STATUS:  cur["status"] = v
        elif att.opcode == 0x12:                      # Write Request
            h, v = int.from_bytes(raw[:2], "little"), raw[2:]
            if h == H_COMMAND:   cur["command"] = v
    if cur: conns.append(cur)
    return [c for c in conns if {"counter","challenge","command","status"} <= c.keys()]

def recover_key(conns):
    """Recovers the key bytes from known plaintexts; checks that they are constant."""
    K = [None]*11
    # bytes 3..6 : challenge in clear -> K = cmd[3:7] XOR challenge
    k36 = {bytes(c["command"][3+j]^c["challenge"][j] for j in range(4)) for c in conns}
    assert len(k36)==1, "K[3:7] not constant"; K[3:7]=list(k36.pop())
    # byte 0 : constant status opcode = 0x00 (success) -> K0 = status[0]
    k0 = {c["status"][0] for c in conns}
    assert len(k0)==1, "K[0] not constant"; K[0]=k0.pop()
    # bytes 1..2 : counter in clear = read+1 (little-endian)
    k12 = {bytes(c["command"][1+j]^((c["counter"]+1).to_bytes(2,"little"))[j] for j in range(2)) for c in conns}
    assert len(k12)==1, "K[1:3] not constant"; K[1:3]=list(k12.pop())
    # bytes 7..10 : CRC-32 (zlib, little-endian) of byte[0:7]
    k710=set()
    for c in conns:
        op = c["command"][0]^K[0]
        body = bytes([op])+(c["counter"]+1).to_bytes(2,"little")+c["challenge"]
        crc = zlib.crc32(body).to_bytes(4,"little")
        k710.add(bytes(c["command"][7+j]^crc[j] for j in range(4)))
    assert len(k710)==1, "K[7:11] not constant"; K[7:11]=list(k710.pop())
    return bytes(K)

def verify(conns, KEY):
    def build(op, ctr, ch):
        body = bytes([op])+ctr.to_bytes(2,"little")+ch
        frame = body+zlib.crc32(body).to_bytes(4,"little")
        return bytes(f^k for f,k in zip(frame,KEY))
    ok=True
    for i,c in enumerate(conns,1):
        op = c["command"][0]^KEY[0]; ctr=c["counter"]+1
        cmd_ok = build(op,ctr,c["challenge"])==c["command"]
        st_ok  = build(0x00,ctr,c["challenge"])==c["status"]
        ok &= cmd_ok and st_ok
        print(f"  conn{i}: read={c['counter']} counter={ctr} op={op} "
              f"({'open' if op==1 else 'close' if op==2 else '?'})  "
              f"command={'OK' if cmd_ok else 'ERR'} status={'OK' if st_ok else 'ERR'}")
    return ok

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv)>1 else "capture-1.pcap"
    conns = extract(path)
    print(f"smart lock connections found: {len(conns)}\n")
    KEY = recover_key(conns)
    print("rebuilding the frames from the plaintext:")
    allok = verify(conns, KEY)
    print(f"\nKEY (11 bytes) = {' '.join(f'{b:02x}' for b in KEY)}")
    print(f"all frames match the capture: {allok}")
