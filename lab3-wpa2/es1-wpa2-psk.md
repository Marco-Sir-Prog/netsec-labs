# Lab 3 – Ex. 1 · Recovering the WPA2 passphrase and decrypting the traffic

The `Acme-WiFi` network uses WPA2-Personal: after the *four-way handshake* every
frame is encrypted with CCMP, and to read the traffic you need the passphrase. It
is recovered offline, without touching the network, by exploiting the structure
of the handshake.

From the passphrase the PMK is derived as
`PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)`: the SSID acts as the salt, so a
handshake is tied to its network. From the PMK, the two nonces and the MAC
addresses the PTK is derived, and message 2 of the handshake carries a MIC
computed with part of it. A candidate passphrase is the right one when it
reproduces that MIC: it is the classic dictionary attack, entirely offline. What
makes it trivial here is the IT policy, which requires passphrases of the form
`Acme` followed by six digits: just 10^6 possibilities.

From the handshake of station `8c:85:90:49:f8:a2` (the one that later generates
data traffic), `hashcat` in mode 22000 with the mask `Acme?d?d?d?d?d?d` returns
`Acme856402`. Supplied to Wireshark as a `wpa-pwd` key, it lets the tool
reconstruct the PTK of every station whose handshake it has seen and decrypt its
traffic. The clear traffic to the intranet contains several decoy responses in
hexadecimal, but the flag travels in a `POST /api/notes`: it is there, and only
there.

It is worth noting the assignment's warning: not all the handshakes in the
capture belong to the right network, and not all of them end with an associated
station. Choosing the wrong handshake leads to a passphrase that decrypts
nothing.

**Tools and commands used.**

```
hcxpcapngtool es1-capture-1.pcap -o acme.22000
hashcat.exe -m 22000 -a 3 acme.22000 Acme?d?d?d?d?d?d
```

In Wireshark: *Preferences → Protocols → IEEE 802.11 → Decryption keys*, key
`wpa-pwd` with value `Acme856402:Acme-WiFi`.

**Flag:** `netsec{7999a2a8936263437d330471f8b2bfe4}`
