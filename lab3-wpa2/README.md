# Lab 3 – WPA2 (Wi-Fi)

Two exercises on 802.11 captures of `Acme-WiFi` (WPA2-Personal, channel 6).

- **[es1-wpa2-psk.md](es1-wpa2-psk.md)** — cracking the `Acme`+6-digit passphrase
  (hashcat `-m 22000`), CCMP decryption in Wireshark and finding the flag in the
  clear intranet traffic. Flag: `netsec{7999a2a8936263437d330471f8b2bfe4}`.
- **[es2-krack.md](es2-krack.md)** — KRACK attack: nonce reuse after the key
  reinstallation makes it possible to read the login via XOR of keystreams,
  without the passphrase. Code: `krack_xor.py`. Flag:
  `netsec{ea5b7700e9fe31f78d52e11d46f88a21}`.

The captures are `es1-capture-1.pcap` and `es2-capture-1.pcap` (both handed out
as `capture-1.pcap`).

`krack_xor.py` reads `c148.hex`, `c331.hex` (the two frame bodies exported from
Wireshark) and `expense-form.txt` (from the assignment's attachments), all in
this folder — see `es2-krack.md`.
