#!/usr/bin/env python3
# Network Security - Lab 4, Ex. 1 (GATT log)
# Rebuilds the log of the ENV-MeetingRoom sensor from a BLE capture (link layer)
# and prints only the flag.
#
# Usage: py ricostruisci_log.py         (with capture-1.pcap in the same folder)

import re

from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE                                        # link layer: carries the access address
from scapy.layers.bluetooth import ATT_Handle_Value_Notification as Notification  # ATT, opcode 0x1b

# The two values found in Wireshark
ACCESS_ADDRESS = 0xDA0E3CB8  # CONNECT_IND to ENV-MeetingRoom (frame 184): Link Layer Data > Access Address
LOG_HANDLE = 0x0027          # Read By Type Response (frame 210): value handle of 6e400001-... (Log Data)

# Dictionary seq -> text. A repeated seq lands on the same key:
# duplicates disappear by themselves, with no dedicated code.
chunks = {}

for pkt in rdpcap("capture-1.pcap"):  # reads every packet in the capture
    # 1) Only the connection with ENV-MeetingRoom: advertising (0x8e89bed6) and
    #    the connection with ENV-Kitchen have different access addresses.
    # 2) Only the Handle Value Notifications: scapy recognizes them by itself
    #    by following the layers BTLE_DATA -> L2CAP_Hdr -> ATT_Hdr.
    if BTLE in pkt and pkt[BTLE].access_addr == ACCESS_ADDRESS and Notification in pkt:
        n = pkt[Notification]

        # 3) Only the Log Data handle: this discards the temperature (0x0023)
        #    and the end-of-dump notification (0x002a).
        if n.gatt_handle == LOG_HANDLE:
            v = bytes(n.value)                     # Value field = seq (2 bytes) | text
            seq = int.from_bytes(v[:2], "little")  # little-endian: 22 00 -> 0x0022 = 34
            chunks[seq] = v[2:]                    # the rest is a piece of the log, in ASCII

# 4) Check: the seqs must go from 0 to the maximum with no gaps.
#    If any is missing I report it, because the flag could be incomplete.
missing = [s for s in range(max(chunks) + 1) if s not in chunks]
if missing:
    print("Warning, missing seqs:", missing)

# 5) Reconstruction: I sort the seqs and join the pieces one after the other.
log = b"".join(chunks[s] for s in sorted(chunks)).decode()

# 6) A flag has the form word{...}: I look for it in the log and print only that.
flag = re.search(r"\w+\{[^}]*\}", log)
print(flag.group() if flag else "Flag not found")
