# Lab 3 – Ex. 2 · Reading the password by reusing a keystream (KRACK)

Here the passphrase is long and random: it cannot be cracked. The attack does not
target the encryption but the state machine of the handshake, and it is the KRACK
described by Vanhoef in 2017. The objective is to read the login password of an
employee, which is the flag.

CCMP is AES in counter mode: its keystream depends on the temporal key (TK), the
transmitter's address and a 48-bit *packet number* that starts from 1 when the
key is installed and must never repeat. Message 3 of the handshake installs the
key; if the access point does not receive message 4, it retransmits it, and a
vulnerable client reinstalls the same key, resetting the packet number. From that
moment the client encrypts new frames with keystreams it has already used.

Keystream reuse is fatal, because for two texts encrypted with the same keystream
`C1 ⊕ C2 = P1 ⊕ P2` holds: knowing one plaintext reveals the other. And one
plaintext we do know: shortly before the attack the victim had uploaded the
public expense form (`expense-form.txt`). XORing the two encrypted frames that
reuse the same packet number with that known form reconstructs the other frame —
the login request — and with it the password. The lesson is that the flaw is in
the protocol, not in CCMP, and it is closed by the client-side patch, which
refuses to reinstall a key already in use.

Of the two frames that reuse the packet number, the encrypted bodies must be
exported from Wireshark (the `data.data` field) and the XOR is done in Python;
`krack_xor.py`, in this folder, accounts for the fact that the first 48 bytes are
headers and that the last 8 are the MIC.

**How to find the pair.** Look for the retransmitted message 3 (same
`wlan_rsna_eapol.keydes.replay_counter`) and, for the same `wlan.ta`, two
protected data frames with the same `wlan.ccmp.extiv` (the packet number).

**Flag:** `netsec{ea5b7700e9fe31f78d52e11d46f88a21}` (user `g.bianchi`)
