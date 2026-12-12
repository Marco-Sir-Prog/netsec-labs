#!/usr/bin/env python3
# =============================================================================
#  Lab 3 - Ex. 2 (KRACK / nonce reuse in WPA2-CCMP)
#  Recovers the victim's login password WITHOUT knowing the passphrase.
#
#  IDEA (known-plaintext attack on the XOR of the keystreams):
#  after the nonce reuse two frames from the client are encrypted with the
#  SAME keystream Z, so:
#        C1 = P1 XOR Z        C2 = P2 XOR Z
#        C1 XOR C2 = P1 XOR P2   ->   P2 = (C1 XOR C2) XOR P1
#  We know the content of P1: it is the body of frame #148, i.e. the upload
#  of the public expense form (expense-form.txt). XORing the two encrypted
#  bodies with the known plaintext rebuilds P2, frame #331 with the login.
#
#  The two encrypted bodies (c148.hex, c331.hex) were exported from Wireshark
#  with the data.data field of the two frames that reuse the same PN; the
#  expense form (expense-form.txt) is in the assignment's attachments.
#
#  Usage:  py krack_xor.py            (with c148.hex, c331.hex, expense-form.txt
#                                       in the same folder)
# =============================================================================

# Encrypted bodies of the two frames; [:-8] strips the 8 bytes of the trailing
# CCMP MIC, which is not part of the useful ciphertext.
c1   = bytes.fromhex(open('c148.hex').read().strip())[:-8]   # frame #148 (known plaintext)
c2   = bytes.fromhex(open('c331.hex').read().strip())[:-8]   # frame #331 (login to read)
form = open('expense-form.txt', 'rb').read()                 # known P1 = payload of #148

# The first 48 bytes of both bodies are skipped: they are the LLC/SNAP (8),
# IPv4 (20) and TCP (20) headers, which are not needed here. From there on is
# the application payload: in #148 it is the known expense form, in #331 the
# login request.
# zip() stops at the shortest, i.e. at the length of the known plaintext.
rec = bytes(a ^ b ^ f for a, b, f in zip(c1[48:], c2[48:], form))

# The rebuilt text (the login request) contains user=...&password=netsec{...}
print(rec.decode('latin1'))
