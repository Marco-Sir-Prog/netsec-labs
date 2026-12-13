# Lab 2 – Fingerprinting behind NAT

Two traffic-analysis exercises, solved in Wireshark without code: in both the
source address distinguishes nothing, and you have to recognize who generated a
connection from how it is made.

- **[es1-tcp-timestamp.md](es1-tcp-timestamp.md)** — distinguish the PCs behind a
  NAT from the line of their TCP timestamps (clock skew).
  Flag: `netsec{42ae21685d4956dabf127397577d6edd243b3d8ed6ceca9a}`.
- **[es2-ja4.md](es2-ja4.md)** — recognize the malware from the JA4 fingerprint
  of its ClientHello. Flag: `netsec{680f645c7411bde580fb4331d0366677c3985cbac6eb91d2}`.

The captures are `es1-capture-1.pcap` and `es2-capture-1.pcap` (both handed out
as `capture-1.pcap`).
