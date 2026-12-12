#!/usr/bin/env python3
"""
Lab 4 - Es. 2 (Smart lock) - ricava la chiave dalla cattura.
Rifa' in codice i passi di Wireshark (attacco known-plaintext sullo XOR).

IDEA: il frame e' cifrato con  cifrato = chiaro XOR chiave  e la chiave e'
sempre la stessa. Quindi se conosco il chiaro di un frame, ricavo la chiave
con  chiave = chiaro XOR cifrato. E il chiaro lo conosco quasi tutto:
  - byte 3..6 : la CHALLENGE viaggia in chiaro nella notifica 0x2a;
  - byte 0    : nello STATO l'opcode e' 0x00 (successo), costante;
  - byte 1..2 : il COUNTER e' il valore letto (handle 0x32) + 1;
  - byte 7..10: il CRC-32 (zlib) dei primi 7 byte lo calcolo io.
Lo script ricava la chiave e controlla che ricostruisca tutti i frame.

Uso:  py ricava_chiave.py capture-1.pcap
Serve scapy (pip install scapy).
"""
import sys, zlib
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE_CONNECT_REQ
from scapy.layers.bluetooth import ATT_Hdr

# handle usati dal lock (si leggono direttamente dai pacchetti: non c'e' discovery)
H_COUNTER, H_CHALLENGE, H_COMMAND, H_STATUS = 0x0032, 0x002a, 0x002d, 0x002f

def extract(path):
    """Un record per connessione: (counter_letto, challenge, frame_comando, frame_stato)."""
    conns, cur = [], None
    for p in rdpcap(path):
        if p.haslayer(BTLE_CONNECT_REQ):
            if cur: conns.append(cur)
            cur = {}
            continue
        if cur is None or not p.haslayer(ATT_Hdr):
            continue
        att = p[ATT_Hdr]; raw = bytes(att.payload)
        if att.opcode == 0x0b:                       # Read Response -> contatore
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
    """Ricava i byte della chiave da chiari noti; controlla che siano costanti."""
    K = [None]*11
    # byte 3..6 : challenge in chiaro -> K = cmd[3:7] XOR challenge
    k36 = {bytes(c["command"][3+j]^c["challenge"][j] for j in range(4)) for c in conns}
    assert len(k36)==1, "K[3:7] non costante"; K[3:7]=list(k36.pop())
    # byte 0 : opcode di stato costante = 0x00 (successo) -> K0 = status[0]
    k0 = {c["status"][0] for c in conns}
    assert len(k0)==1, "K[0] non costante"; K[0]=k0.pop()
    # byte 1..2 : contatore in chiaro = letto+1 (little-endian)
    k12 = {bytes(c["command"][1+j]^((c["counter"]+1).to_bytes(2,"little"))[j] for j in range(2)) for c in conns}
    assert len(k12)==1, "K[1:3] non costante"; K[1:3]=list(k12.pop())
    # byte 7..10 : CRC-32 (zlib, little-endian) di byte[0:7]
    k710=set()
    for c in conns:
        op = c["command"][0]^K[0]
        body = bytes([op])+(c["counter"]+1).to_bytes(2,"little")+c["challenge"]
        crc = zlib.crc32(body).to_bytes(4,"little")
        k710.add(bytes(c["command"][7+j]^crc[j] for j in range(4)))
    assert len(k710)==1, "K[7:11] non costante"; K[7:11]=list(k710.pop())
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
        print(f"  conn{i}: letto={c['counter']} counter={ctr} op={op} "
              f"({'apri' if op==1 else 'chiudi' if op==2 else '?'})  "
              f"comando={'OK' if cmd_ok else 'ERR'} stato={'OK' if st_ok else 'ERR'}")
    return ok

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv)>1 else "capture-1.pcap"
    conns = extract(path)
    print(f"connessioni dello smart lock trovate: {len(conns)}\n")
    KEY = recover_key(conns)
    print("ricostruzione dei frame dal chiaro:")
    allok = verify(conns, KEY)
    print(f"\nCHIAVE (11 byte) = {' '.join(f'{b:02x}' for b in KEY)}")
    print(f"tutti i frame combaciano con la cattura: {allok}")
