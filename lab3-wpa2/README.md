# Lab 3 – WPA2 (Wi-Fi)

Due esercizi su catture 802.11 di `Acme-WiFi` (WPA2-Personal, canale 6).

- **[es1-wpa2-psk.md](es1-wpa2-psk.md)** — crack della passphrase `Acme`+6 cifre
  (hashcat `-m 22000`), decifratura CCMP in Wireshark e ricerca della flag nel traffico
  intranet in chiaro. Flag: `netsec{7999a2a8936263437d330471f8b2bfe4}`.
- **[es2-krack.md](es2-krack.md)** — attacco KRACK: il riuso del nonce dopo la
  reinstallazione di chiave permette di leggere il login via XOR di keystream, senza la
  passphrase. Codice: `krack_xor.py`. Flag: `netsec{ea5b7700e9fe31f78d52e11d46f88a21}`.

`krack_xor.py` richiede `c148.hex`, `c331.hex` ed `expense-form.txt` (esportati da
Wireshark / allegati della consegna) nella stessa cartella — vedi `es2-krack.md`.
